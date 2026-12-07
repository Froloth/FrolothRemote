import Foundation
import KcSecretCrypto
import KcSecretProtocol
import KcSecretStorage
import Observation

public enum ProxyAuthState: Equatable, Sendable {
    case idle
    case waiting(requestID: UUID)
    case approved(deviceName: String)
    case denied(String)
    case timedOut
    case failed(String)
}

@MainActor @Observable
public final class ProxyAuthClient {
    public typealias RequestApproval = @Sendable (ApprovalRequest) async throws -> ApprovalDecision

    public private(set) var state: ProxyAuthState = .idle
    private let identity: DeviceIdentity
    private let requestApproval: RequestApproval
    @ObservationIgnored private var cancellation: AsyncStream<Void>.Continuation?

    public init(identity: DeviceIdentity, requestApproval: @escaping RequestApproval) {
        self.identity = identity
        self.requestApproval = requestApproval
    }

    @discardableResult
    public func request(
        domain: String, reason: String, callerProcess: String, timeoutSeconds: TimeInterval = 120
    ) async -> ProxyAuthState {
        cancel()
        let reason = reason.trimmingCharacters(in: .whitespacesAndNewlines)
        let request = ApprovalRequest.proxyAuth(
            domain: domain, reason: reason.isEmpty ? "본인 확인 대리 인증" : reason,
            requesterDeviceID: identity.id, callerProcess: callerProcess, timeoutSeconds: timeoutSeconds
        )
        let (cancelSignal, continuation) = AsyncStream<Void>.makeStream()
        cancellation = continuation
        state = .waiting(requestID: request.id)

        let result: ProxyAuthState
        do {
            let decision = try await withThrowingTaskGroup(of: ApprovalDecision.self) { group in
                group.addTask { [requestApproval] in try await requestApproval(request) }
                group.addTask {
                    for await _ in cancelSignal { throw CancellationError() }
                    throw CancellationError()
                }
                defer { group.cancelAll() }
                guard let decision = try await group.next() else { throw CancellationError() }
                return decision
            }
            try Task.checkCancellation()
            switch decision {
            case let .approved(_, _, _, deviceName): result = .approved(deviceName: deviceName ?? "신뢰 기기")
            case .denied(let reason): result = .denied(reason ?? "승인 요청을 거절했습니다.")
            case .timedOut: result = .timedOut
            case .unavailable(let reason): result = .failed(StatusFeed.redact(reason))
            }
        } catch is CancellationError {
            result = .idle
        } catch {
            result = .failed(StatusFeed.redact(error.localizedDescription))
        }
        continuation.finish()
        if state == .waiting(requestID: request.id) {
            cancellation = nil
            state = result
            return result
        }
        return .idle
    }

    public func cancel() {
        cancellation?.yield()
        cancellation?.finish()
        cancellation = nil
        state = .idle
    }

    static func cloudKitApproval(
        _ request: ApprovalRequest, selector: RelayTransportSelector, directory: TrustedDeviceDirectory
    ) async throws -> ApprovalDecision {
        guard let localID = request.requesterDeviceID, let transport = selector.activeTransport() else {
            return .unavailable("CloudKit에 연결된 신뢰 기기가 필요합니다.")
        }
        let devices = try await directory.discoverRemoteDevices(excluding: localID, via: transport)
        guard !devices.isEmpty else { return .unavailable("응답할 신뢰 기기가 없습니다.") }
        try Task.checkCancellation()
        guard selector.isCloudKitEnabled else { return .unavailable("CloudKit 연결이 꺼져 있습니다.") }
        let envelope = try ApprovalRelayEnvelope(
            request: request, challengeNonce: TOTPAuth.randomBytes(count: 32), dispatchedAt: request.createdAt
        )
        let arbiter = ApprovalArbiter(requireCanonicalDigest: true)
        arbiter.registerPendingRequest(request, challengeNonce: envelope.challengeNonce, pairedDevices: devices)
        defer { try? transport.dismissApprovalRequest(requestID: request.id) }

        try transport.publishApprovalRequest(ApprovalRelayCodec.encode(envelope), requestID: request.id)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        while Date() < request.expiresAt {
            try Task.checkCancellation()
            guard selector.isCloudKitEnabled else { return .unavailable("CloudKit 연결이 꺼져 있습니다.") }
            if let raw = try transport.fetchApprovalResponse(requestID: request.id)?.data,
               let signed = try? decoder.decode(SignedRemoteApprovalResponse.self, from: raw) {
                _ = arbiter.submitRemoteResponse(signed)
                if let (decision, _) = arbiter.currentDecision(for: request.id) { return decision }
            }
            try await Task.sleep(for: .milliseconds(250))
        }
        return .timedOut
    }
}
