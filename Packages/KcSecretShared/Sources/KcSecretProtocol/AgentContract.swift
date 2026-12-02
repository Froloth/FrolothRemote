import Foundation
import KcSecretDomain

/// Deterministic CLI exit codes designed for AI coding agents and automation scripts.
public enum AgentExitCode: Int32, Codable, Equatable, Sendable {
    case ok = 0
    case generalError = 1
    case invalidUsage = 2
    case missingSecret = 3
    case secretExpired = 4
    case approvalDenied = 5
    case approvalTimeout = 6
    case authUnavailable = 7
    case daemonUnavailable = 8
}

/// Machine-readable error codes emitted in structured `--json` responses.
public enum AgentErrorCode: String, Codable, Equatable, Sendable {
    case missingSecret = "missing_secret"
    case secretExpired = "secret_expired"
    case approvalDenied = "approval_denied"
    case approvalTimeout = "approval_timeout"
    case authUnavailable = "auth_unavailable"
    case vaultLocked = "vault_locked"
    case daemonUnavailable = "daemon_unavailable"
    case invalidUsage = "invalid_usage"
    case internalError = "internal_error"
    case domainMismatch = "domain_mismatch"
    case captchaRequired = "captcha_required"
    case loginFailed = "login_failed"
    case sessionExpired = "session_expired"
    case webRequestFailed = "web_request_failed"
    case leaseDenied = "lease_denied"
    case leaseExpired = "lease_expired"
    case leaseRevoked = "lease_revoked"
    case leaseExhausted = "lease_exhausted"
    case bridgeDenied = "bridge_denied"
    case dropConsumed = "drop_consumed"
}

/// Structured error response containing actionable `next_action` guidance for agents.
/// Never carries secret plaintext.
public struct AgentErrorPayload: Codable, Equatable, Sendable {
    public let ok: Bool
    public let error: AgentErrorCode
    public let message: String
    public let keys: [String]
    public let nextAction: String

    enum CodingKeys: String, CodingKey {
        case ok
        case error
        case message
        case keys
        case nextAction = "next_action"
    }

    public init(
        error: AgentErrorCode,
        message: String,
        keys: [String] = [],
        nextAction: String
    ) {
        self.ok = false
        self.error = error
        self.message = message
        self.keys = keys
        self.nextAction = nextAction
    }
}

/// Transparent, zero-secret approval lifecycle event emitted for agents and UI observers.
public enum ApprovalEventKind: String, Codable, Equatable, Sendable {
    case pending = "approval_pending"
    case granted = "approval_granted"
    case denied = "approval_denied"
    case timedOut = "approval_timeout"
    case unavailable = "approval_unavailable"
}

public struct ApprovalEventPayload: Codable, Equatable, Sendable {
    public let event: ApprovalEventKind
    public let requestID: UUID
    public let keys: [String]
    public let action: String?
    public let domain: String?
    public let commandSummary: String?
    public let authLevel: SecretAuthLevel
    public let method: ApprovalAuthMethod?
    public let deviceName: String?
    public let reason: String?

    enum CodingKeys: String, CodingKey {
        case event
        case requestID = "request_id"
        case keys
        case action
        case domain
        case commandSummary = "command_summary"
        case authLevel = "auth_level"
        case method
        case deviceName = "device_name"
        case reason
    }

    public init(
        event: ApprovalEventKind,
        requestID: UUID,
        keys: [String],
        action: String? = nil,
        domain: String? = nil,
        commandSummary: String? = nil,
        authLevel: SecretAuthLevel,
        method: ApprovalAuthMethod? = nil,
        deviceName: String? = nil,
        reason: String? = nil
    ) {
        self.event = event
        self.requestID = requestID
        self.keys = keys
        self.action = action
        self.domain = domain
        self.commandSummary = commandSummary
        self.authLevel = authLevel
        self.method = method
        self.deviceName = deviceName
        self.reason = reason
    }
}
