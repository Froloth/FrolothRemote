import CryptoKit
import Foundation
import KcSecretDomain
import Security

public enum TOTPAuthError: Error, Equatable, CustomStringConvertible {
    case randomGenerationFailed(OSStatus)
    case invalidBase32
    case keychainError(operation: String, status: Int32, message: String)

    public var description: String {
        switch self {
        case let .randomGenerationFailed(status):
            return "Failed to generate cryptographically secure random bytes (OSStatus \(status))."
        case .invalidBase32:
            return "Invalid Base32 TOTP secret."
        case let .keychainError(operation, status, message):
            return "Keychain auth \(operation) failed (OSStatus \(status)): \(message)"
        }
    }
}

/// Pure RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30-second step) and constant-time comparison helpers.
public enum TOTPAuth {
    public static let defaultDigits = 6
    public static let defaultPeriod: TimeInterval = 30
    public static let defaultAllowedSkewSteps: Int64 = 1

    /// Generates `byteCount` cryptographically secure random bytes.
    public static func randomBytes(count: Int) throws -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        guard status == errSecSuccess else {
            throw TOTPAuthError.randomGenerationFailed(status)
        }
        return Data(bytes)
    }

    /// Generates a URL-safe base64url token (no padding) with `byteCount` bytes of entropy.
    public static func randomURLSafeToken(byteCount: Int = 32) throws -> String {
        let data = try randomBytes(count: byteCount)
        return data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Generates a 160-bit (20-byte) TOTP seed as recommended by RFC 4226 / RFC 6238.
    public static func generateSecret() throws -> Data {
        try randomBytes(count: 20)
    }

    /// Computes a 6-digit RFC 6238 TOTP code for a given time step.
    public static func code(
        for secret: Data,
        timeStep: Int64,
        digits: Int = defaultDigits
    ) -> String {
        var bigEndianCounter = UInt64(bitPattern: timeStep).bigEndian
        let counterData = withUnsafeBytes(of: &bigEndianCounter) { Data($0) }
        let key = SymmetricKey(data: secret)
        let mac = HMAC<Insecure.SHA1>.authenticationCode(for: counterData, using: key)
        let macBytes = Array(mac)

        let offset = Int(macBytes[macBytes.count - 1] & 0x0F)
        let truncated: UInt32 =
            (UInt32(macBytes[offset] & 0x7F) << 24)
            | (UInt32(macBytes[offset + 1]) << 16)
            | (UInt32(macBytes[offset + 2]) << 8)
            | UInt32(macBytes[offset + 3])

        let modulo: UInt32 = digits == 6 ? 1_000_000 : UInt32(pow(10.0, Double(digits)))
        let numeric = truncated % modulo
        return String(format: "%0\(digits)u", numeric)
    }

    /// Computes the TOTP code for a given `Date`.
    public static func code(
        for secret: Data,
        at date: Date,
        period: TimeInterval = defaultPeriod,
        digits: Int = defaultDigits
    ) -> String {
        let step = Int64(floor(date.timeIntervalSince1970 / period))
        return code(for: secret, timeStep: step, digits: digits)
    }

    /// Verifies a user-supplied TOTP code within `±allowedSkewSteps` and rejects already-used time steps.
    /// Returns the matched `timeStep` on success, or `nil` on failure.
    public static func verify(
        code rawCode: String,
        secret: Data,
        at date: Date,
        period: TimeInterval = defaultPeriod,
        digits: Int = defaultDigits,
        allowedSkewSteps: Int64 = defaultAllowedSkewSteps,
        usedSteps: Set<Int64> = []
    ) -> Int64? {
        let normalized = rawCode
            .replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "-", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)

        guard normalized.count == digits, normalized.allSatisfy({ $0.isASCII && $0.isNumber }) else {
            return nil
        }

        let currentStep = Int64(floor(date.timeIntervalSince1970 / period))
        let candidateBytes = Data(normalized.utf8)

        for delta in (-allowedSkewSteps)...allowedSkewSteps {
            let step = currentStep + delta
            if usedSteps.contains(step) {
                continue
            }
            let expected = code(for: secret, timeStep: step, digits: digits)
            if constantTimeEqual(candidateBytes, Data(expected.utf8)) {
                return step
            }
        }
        return nil
    }

    /// Builds a standard `otpauth://totp/...` URI compatible with Apple Passwords, 1Password, and Authenticator apps.
    public static func otpauthURI(
        secret: Data,
        label: String,
        issuer: String = "kc-secret"
    ) -> String {
        let encodedBase32 = base32Encode(secret)
        let allowed = CharacterSet.urlPathAllowed.subtracting(CharacterSet(charactersIn: "/:?#"))
        let safeIssuer = issuer.addingPercentEncoding(withAllowedCharacters: allowed) ?? issuer
        let safeLabel = label.addingPercentEncoding(withAllowedCharacters: allowed) ?? label
        return "otpauth://totp/\(safeIssuer):\(safeLabel)?secret=\(encodedBase32)&issuer=\(safeIssuer)&algorithm=SHA1&digits=\(defaultDigits)&period=\(Int(defaultPeriod))"
    }

    /// Constant-time comparison of two byte sequences.
    public static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else {
            return false
        }
        var diff: UInt8 = 0
        for (a, b) in zip(lhs, rhs) {
            diff |= (a ^ b)
        }
        return diff == 0
    }

    public static func constantTimeEqual(_ lhs: String, _ rhs: String) -> Bool {
        constantTimeEqual(Data(lhs.utf8), Data(rhs.utf8))
    }

    // MARK: - RFC 4648 Base32

    private static let base32Alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

    public static func base32Encode(_ data: Data) -> String {
        guard !data.isEmpty else { return "" }
        var output = ""
        var buffer: UInt32 = 0
        var bitsLeft = 0

        for byte in data {
            buffer = (buffer << 8) | UInt32(byte)
            bitsLeft += 8
            while bitsLeft >= 5 {
                let index = Int((buffer >> UInt32(bitsLeft - 5)) & 0x1F)
                output.append(base32Alphabet[index])
                bitsLeft -= 5
            }
        }
        if bitsLeft > 0 {
            let index = Int((buffer << UInt32(5 - bitsLeft)) & 0x1F)
            output.append(base32Alphabet[index])
        }
        return output
    }

    public static func base32Decode(_ input: String) throws -> Data {
        let cleaned = input
            .uppercased()
            .replacingOccurrences(of: "=", with: "")
            .replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "-", with: "")

        guard !cleaned.isEmpty else {
            throw TOTPAuthError.invalidBase32
        }

        var output = Data()
        var buffer: UInt32 = 0
        var bitsLeft = 0

        for char in cleaned {
            let value: UInt32
            switch char {
            case "A"..."Z":
                value = UInt32(char.asciiValue! - Character("A").asciiValue!)
            case "2"..."7":
                value = UInt32(char.asciiValue! - Character("2").asciiValue!) + 26
            default:
                throw TOTPAuthError.invalidBase32
            }
            buffer = (buffer << 5) | value
            bitsLeft += 5
            if bitsLeft >= 8 {
                let byte = UInt8((buffer >> UInt32(bitsLeft - 8)) & 0xFF)
                output.append(byte)
                bitsLeft -= 8
            }
        }
        return output
    }
}

/// Isolated storage for the owner's legacy remote TOTP verification seed.
/// Deprecated in kc-secret v2 (scheduled for removal in favor of Passkey,
/// iPhone Device Key, and macOS system authentication).
/// Stored under a separate Keychain service (`<service>.auth`) so normal secret
/// listing and `run` injection can never read or expose the TOTP seed.
public protocol OwnerAuthStore {
    func saveTOTPSeed(_ seed: Data) throws
    func loadTOTPSeed() throws -> Data?
    func hasTOTPSeed() throws -> Bool
    @discardableResult
    func deleteTOTPSeed() throws -> Bool
}

public final class KeychainOwnerAuthStore: OwnerAuthStore {
    public static let defaultAccount = "owner-totp-v1"

    public let service: String
    public let account: String

    public init(
        service: String = "\(KcSecretServiceDefaults.resolvedService()).auth",
        account: String = KeychainOwnerAuthStore.defaultAccount
    ) {
        self.service = service
        self.account = account
    }

    public func saveTOTPSeed(_ seed: Data) throws {
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]

        var addQuery = baseQuery
        addQuery[kSecValueData as String] = seed
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly

        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        if addStatus == errSecSuccess {
            return
        }
        if addStatus == errSecDuplicateItem {
            let updateAttributes: [String: Any] = [
                kSecValueData as String: seed,
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            ]
            let updateStatus = SecItemUpdate(
                baseQuery as CFDictionary,
                updateAttributes as CFDictionary
            )
            guard updateStatus == errSecSuccess else {
                throw Self.makeError(operation: "update", status: updateStatus)
            }
            return
        }
        throw Self.makeError(operation: "add", status: addStatus)
    }

    public func loadTOTPSeed() throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw Self.makeError(operation: "read", status: status)
        }
        return item as? Data
    }

    public func hasTOTPSeed() throws -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        if status == errSecSuccess {
            return true
        }
        if status == errSecItemNotFound {
            return false
        }
        throw Self.makeError(operation: "status", status: status)
    }

    @discardableResult
    public func deleteTOTPSeed() throws -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let status = SecItemDelete(query as CFDictionary)
        if status == errSecSuccess {
            return true
        }
        if status == errSecItemNotFound {
            return false
        }
        throw Self.makeError(operation: "delete", status: status)
    }

    private static func makeError(operation: String, status: OSStatus) -> TOTPAuthError {
        let message = (SecCopyErrorMessageString(status, nil) as String?) ?? "Unknown Keychain error"
        return .keychainError(operation: operation, status: status, message: message)
    }
}
