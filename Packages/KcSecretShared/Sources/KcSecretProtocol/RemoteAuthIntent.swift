import CryptoKit
import Foundation

/// A remote, single-use approval of a non-secret action. Only a hash of the
/// service's fresh challenge belongs here. Never pass a QR payload, password,
/// access token, or private URL as a label or as the comparison number.
public struct RemoteAuthIntent: Sendable, Equatable {
    public static let subject = "remote-auth"

    public let method: String
    public let service: String
    public let action: String
    public let challengeSHA256: String
    public let comparisonCode: String?
    public let ttlSeconds: Int

    public enum ValidationError: Error, Equatable {
        case invalidMethod, invalidService, invalidAction, invalidChallenge, invalidComparisonCode, invalidTTL
    }

    private static let titles = [
        "sign_in": "원격 로그인",
        "pair_qr": "QR 페어링",
        "confirm": "원격 확인",
        "custom": "사용자 지정 작업",
    ]

    public init(method: String, service: String, action: String, challengeSHA256: String,
                comparisonCode: String? = nil, ttlSeconds: Int = 120) throws {
        guard Self.titles[method] != nil else { throw ValidationError.invalidMethod }
        guard Self.validLabel(service, limit: 40) else { throw ValidationError.invalidService }
        guard Self.validLabel(action, limit: 64) else { throw ValidationError.invalidAction }
        guard Self.validDigest(challengeSHA256) else { throw ValidationError.invalidChallenge }
        if let comparisonCode {
            guard comparisonCode.utf8.count == 6, comparisonCode.utf8.allSatisfy({ (48...57).contains($0) })
            else { throw ValidationError.invalidComparisonCode }
        } else if method == "pair_qr" {
            throw ValidationError.invalidComparisonCode
        }
        guard (1...120).contains(ttlSeconds) else { throw ValidationError.invalidTTL }

        self.method = method
        self.service = service
        self.action = action
        self.challengeSHA256 = challengeSHA256
        self.comparisonCode = comparisonCode
        self.ttlSeconds = ttlSeconds
    }

    public var authorization: IPCAuthorizeActionRequest {
        IPCAuthorizeActionRequest(
            kind: .agentTool, subject: Self.subject, operation: method, summary: summary,
            parametersDigest: parametersDigest, requestedTTLSeconds: ttlSeconds, requestedMaxUses: 1,
            risk: "strict", allowRemoteUnlock: true, preferRemoteUnlock: true
        )
    }

    public func consumption(leaseID: UUID) -> IPCConsumeActionRequest {
        IPCConsumeActionRequest(leaseId: leaseID, kind: .agentTool, subject: Self.subject,
                                operation: method, parametersDigest: parametersDigest)
    }

    /// Validates the complete wire shape. The daemon separately authenticates the
    /// caller and atomically consumes the matching, unexpired lease exactly once.
    public static func permits(_ request: IPCRequestEnvelope) -> Bool {
        switch request.method {
        case .authorizeAction:
            guard let payload = request.authorizeAction, payload.summary.utf8.count <= 512 else { return false }
            let parts = payload.summary.components(separatedBy: " · ")
            guard parts.count == 6 else { return false }
            let code = parts[3] == "확인 번호 없음" ? nil : String(parts[3].suffix(6))
            guard let intent = try? Self(method: payload.operation, service: parts[1], action: parts[2],
                                         challengeSHA256: parts[5], comparisonCode: code,
                                         ttlSeconds: payload.requestedTTLSeconds) else { return false }
            let expected = intent.authorization
            // Swift string equality also accepts canonically equivalent Unicode.
            guard expected.summary.utf8.elementsEqual(payload.summary.utf8) else { return false }
            return request == IPCRequestEnvelope(id: request.id, method: .authorizeAction, authorizeAction: expected)
        case .consumeAction:
            guard let payload = request.consumeAction, payload.kind == .agentTool, payload.subject == subject,
                  titles[payload.operation] != nil, let digest = payload.parametersDigest, validDigest(digest)
            else { return false }
            return request == IPCRequestEnvelope(id: request.id, method: .consumeAction, consumeAction: payload)
        default:
            return false
        }
    }

    private var summary: String {
        let number = comparisonCode ?? "없음"
        return [Self.titles[method] ?? method, service, action, "확인 번호 \(number)", "\(ttlSeconds)초",
                challengeSHA256].joined(separator: " · ")
    }

    private var parametersDigest: String {
        // The label alphabet excludes NUL. Include the exact displayed text as
        // well as the operation identifier so no other method can reuse it.
        let canonical = "remote-auth/v1\0\(method)\0\(summary)"
        return SHA256.hash(data: Data(canonical.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private static func validDigest(_ value: String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    private static func validLabel(_ value: String, limit: Int) -> Bool {
        guard value.utf8.count <= limit * 3, (1...limit).contains(value.unicodeScalars.count),
              !value.hasPrefix(" "), !value.hasSuffix(" "), !value.contains("  ") else { return false }
        var hasText = false
        var asciiRun = 0
        for scalar in value.unicodeScalars {
            switch scalar.value {
            case 48...57, 65...90, 97...122: hasText = true; asciiRun += 1
            case 0xAC00...0xD7A3: hasText = true; asciiRun = 0
            case 32, 46: asciiRun = 0
            case 45, 95: asciiRun += 1
            default: return false
            }
            // Reject long opaque hex and Base64URL tokens in display fields.
            guard asciiRun < 32 else { return false }
        }
        return hasText
    }
}
