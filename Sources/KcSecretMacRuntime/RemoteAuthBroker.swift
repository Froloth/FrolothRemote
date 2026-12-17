import Darwin
import Foundation
import KcSecretProtocol

/// The sending thread owns close(). Cancellation interrupts a blocked read
/// under the same lock that removes the descriptor before it can be reused.
final class RemoteAuthCancellation: @unchecked Sendable {
    private let lock = NSLock()
    private var socket: Int32?
    private var failure: RemoteAuthBroker.Failure?

    func attach(_ fd: Int32) throws {
        try lock.withLock {
            if let failure { throw failure }
            socket = fd
        }
    }

    func detach() { lock.withLock { socket = nil } }

    func cancel(_ reason: RemoteAuthBroker.Failure = .cancelled) {
        lock.withLock {
            guard failure == nil else { return }
            failure = reason
            if let socket { _ = shutdown(socket, SHUT_RDWR) }
        }
    }

    var isCancelled: Bool { lock.withLock { failure == .cancelled } }

    func check() throws {
        if let failure = lock.withLock({ failure }) { throw failure }
        if Task.isCancelled { throw RemoteAuthBroker.Failure.cancelled }
    }
}

/// CLI and MCP report approval only after consuming the same single-use scope.
/// Neither transport ever sees a lease, device identification, or approval text.
public enum RemoteAuthBroker {
    public enum Failure: String, Error {
        case invalid = "invalid_usage"
        case unavailable = "daemon_unavailable"
        case denied = "approval_denied"
        case timeout = "approval_timeout"
        case cancelled = "cancelled"
        case unverified = "invalid_response"
        case noApprover = "auth_unavailable"

        public var exitCode: AgentExitCode {
            switch self {
            case .invalid: .invalidUsage
            case .unavailable: .daemonUnavailable
            case .timeout: .approvalTimeout
            case .noApprover: .authUnavailable
            case .denied, .cancelled, .unverified: .approvalDenied
            }
        }

        public var message: String {
            switch self {
            case .invalid: "Invalid remote approval inputs."
            case .unavailable: "The signed RemoteSudo Mac broker could not be reached."
            case .denied: "Remote approval was denied."
            case .timeout: "Remote approval timed out."
            case .cancelled: "Remote approval was cancelled."
            case .unverified: "Remote approval could not be verified."
            case .noApprover: "A paired remote approver is unavailable."
            }
        }
    }

    static func trustsServer(_ peer: IPCPeerContext) -> Bool {
        peer.uid == geteuid() && peer.isAppleGenericSigned && !peer.isAdHoc
            && peer.teamIdentifier == "HY47J4787Q" && peer.signingIdentifier == "dev.oozoofrog.RemoteSudoMac"
    }

    public static func request(_ intent: RemoteAuthIntent, client: any DaemonIPCClient) throws -> [String: Any] {
        try request(intent, client: client, cancellation: RemoteAuthCancellation())
    }

    static func request(_ intent: RemoteAuthIntent, client: any DaemonIPCClient,
                        cancellation: RemoteAuthCancellation) throws -> [String: Any] {
        try authorizeAndConsume(intent.authorization, client: client, cancellation: cancellation,
                                consumption: intent.consumption(leaseID:))
        return ["ok": true, "approved": true, "method": intent.method]
    }

    public static func sendInvitation(_ invitation: RemoteInvitation,
                                      client: any DaemonIPCClient) throws -> [String: Any] {
        try sendInvitation(invitation, client: client, cancellation: RemoteAuthCancellation())
    }

    static func sendInvitation(_ invitation: RemoteInvitation, client: any DaemonIPCClient,
                               cancellation: RemoteAuthCancellation) throws -> [String: Any] {
        try authorizeAndConsume(invitation.authorization, validUntil: invitation.expiresAt, client: client,
                                cancellation: cancellation, consumption: invitation.consumption(leaseID:))
        // The recipient acknowledged delivery. Access still requires its own approval.
        return ["ok": true, "delivered": true, "approved": false]
    }

    private static func authorizeAndConsume(_ scope: IPCAuthorizeActionRequest, validUntil: Date? = nil,
                                            client: any DaemonIPCClient, cancellation: RemoteAuthCancellation,
                                            consumption: (UUID) -> IPCConsumeActionRequest) throws {
        let ttl = Double(scope.requestedTTLSeconds)
        let wait = min(ttl, validUntil?.timeIntervalSinceNow ?? ttl)
        guard wait > 0 else { throw Failure.timeout }
        let deadline = ContinuousClock.now.advanced(by: .seconds(wait))
        let timeout = DispatchWorkItem { [weak cancellation] in cancellation?.cancel(.timeout) }
        DispatchQueue.global().asyncAfter(deadline: .now() + wait, execute: timeout)
        defer { timeout.cancel() }

        func exchange(_ request: IPCRequestEnvelope) throws -> IPCResponseEnvelope {
            try cancellation.check()
            guard ContinuousClock.now < deadline else { throw Failure.timeout }
            let response: IPCResponseEnvelope
            do {
                if let socket = client as? UnixSocketIPCClient {
                    response = try socket.send(request, remoteAuth: cancellation)
                } else {
                    response = try client.send(request)
                }
            } catch {
                try cancellation.check()
                throw Failure.unavailable
            }
            try cancellation.check()
            guard ContinuousClock.now < deadline else { throw Failure.timeout }
            guard response.id == request.id else { throw Failure.unverified }
            guard response.ok, response.error == nil, response.exitCode == .ok else {
                switch response.exitCode {
                case .approvalTimeout: throw Failure.timeout
                case .authUnavailable: throw Failure.noApprover
                case .daemonUnavailable: throw Failure.unavailable
                case .invalidUsage: throw Failure.invalid
                default: throw Failure.denied
                }
            }
            return response
        }

        let issued = try exchange(IPCRequestEnvelope(method: .authorizeAction, authorizeAction: scope))
        guard let lease = issued.actionAuthorized,
              lease.kind == scope.kind, lease.subject == scope.subject, lease.operation == scope.operation,
              lease.parametersDigest == scope.parametersDigest,
              lease.authMethod == ApprovalAuthMethod.remoteIOSDeviceKey.rawValue,
              lease.approvedByDeviceID != nil, let fingerprint = lease.approvedByDeviceKeySHA256,
              fingerprint.utf8.count == 64, fingerprint.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              lease.remainingUses == 1, lease.expiresAt > Date(),
              lease.expiresAt.timeIntervalSinceNow <= ttl else { throw Failure.unverified }
        let spend = consumption(lease.leaseId)
        guard spend.leaseId == lease.leaseId, spend.kind == lease.kind, spend.subject == lease.subject,
              spend.operation == lease.operation, spend.parametersDigest == lease.parametersDigest
        else { throw Failure.unverified }
        let consumed = try exchange(IPCRequestEnvelope(method: .consumeAction, consumeAction: spend))
        guard let result = consumed.actionConsumed, result.leaseId == lease.leaseId,
              result.remainingUses == 0, result.expiresAt == lease.expiresAt, result.expiresAt > Date()
        else { throw Failure.unverified }
    }
}
