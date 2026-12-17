import CryptoKit
import Foundation

public enum WebAuthnError: Error, Equatable, CustomStringConvertible {
    case invalidClientDataJSON
    case invalidType(expected: String, actual: String)
    case challengeMismatch
    case challengeNotFoundOrExpired
    case originMismatch(expected: String, actual: String)
    case crossOriginNotAllowed
    case invalidAuthenticatorData
    case rpIDHashMismatch
    case userNotPresent
    case userNotVerified
    case missingAttestedCredentialData
    case invalidCBOR(String)
    case unsupportedCOSEKey(String)
    case invalidSignature
    case signCountRollback(stored: UInt32, received: UInt32)

    public var description: String {
        switch self {
        case .invalidClientDataJSON:
            return "Malformed WebAuthn clientDataJSON."
        case let .invalidType(expected, actual):
            return "Invalid WebAuthn type: expected '\(expected)', got '\(actual)'."
        case .challengeMismatch:
            return "WebAuthn challenge mismatch."
        case .challengeNotFoundOrExpired:
            return "WebAuthn challenge is missing, expired, or already used."
        case let .originMismatch(expected, actual):
            return "WebAuthn origin mismatch: expected '\(expected)', got '\(actual)'."
        case .crossOriginNotAllowed:
            return "WebAuthn cross-origin requests are not allowed."
        case .invalidAuthenticatorData:
            return "Malformed WebAuthn authenticatorData."
        case .rpIDHashMismatch:
            return "WebAuthn RP ID hash mismatch."
        case .userNotPresent:
            return "WebAuthn user presence (UP) flag was not set."
        case .userNotVerified:
            return "WebAuthn user verification (UV) flag was not set."
        case .missingAttestedCredentialData:
            return "WebAuthn registration authenticatorData missing attested credential data."
        case let .invalidCBOR(reason):
            return "Invalid CBOR payload: \(reason)"
        case let .unsupportedCOSEKey(reason):
            return "Unsupported COSE key: \(reason)"
        case .invalidSignature:
            return "WebAuthn ECDSA P-256 signature verification failed."
        case let .signCountRollback(stored, received):
            return "WebAuthn signCount rollback detected (stored: \(stored), received: \(received))."
        }
    }
}

/// Minimal RFC 8949 CBOR value representation sufficient for WebAuthn attestationObject & COSE_Key.
public enum CBORValue: Equatable, Sendable {
    case unsigned(UInt64)
    case negative(Int64) // Actual value (e.g. -7 for ES256)
    case bytes(Data)
    case text(String)
    case array([CBORValue])
    case map([(CBORValue, CBORValue)])
    case bool(Bool)
    case null

    public static func == (lhs: CBORValue, rhs: CBORValue) -> Bool {
        switch (lhs, rhs) {
        case let (.unsigned(a), .unsigned(b)): return a == b
        case let (.negative(a), .negative(b)): return a == b
        case let (.bytes(a), .bytes(b)): return a == b
        case let (.text(a), .text(b)): return a == b
        case let (.array(a), .array(b)): return a == b
        case let (.bool(a), .bool(b)): return a == b
        case (.null, .null): return true
        case let (.map(a), .map(b)):
            guard a.count == b.count else { return false }
            return zip(a, b).allSatisfy { $0.0 == $1.0 && $0.1 == $1.1 }
        default:
            return false
        }
    }

    public func mapValue(forKey key: CBORValue) -> CBORValue? {
        guard case let .map(pairs) = self else { return nil }
        return pairs.first(where: { $0.0 == key })?.1
    }

    public var intValue: Int64? {
        switch self {
        case let .unsigned(u) where u <= UInt64(Int64.max): return Int64(u)
        case let .negative(n): return n
        default: return nil
        }
    }

    public var bytesValue: Data? {
        if case let .bytes(d) = self { return d }
        return nil
    }
}

public enum CBORCodec {
    public static let maxDepth = 16

    public static func decode(_ data: Data) throws -> CBORValue {
        let bytes = Array(data)
        var offset = 0
        let value = try decodeValue(bytes, offset: &offset, depth: 0)
        guard offset == bytes.count else {
            throw WebAuthnError.invalidCBOR("Unexpected trailing bytes at offset \(offset)")
        }
        return value
    }

    public static func decodePrefix(_ bytes: [UInt8], offset: inout Int) throws -> CBORValue {
        try decodeValue(bytes, offset: &offset, depth: 0)
    }

    private static func decodeValue(_ bytes: [UInt8], offset: inout Int, depth: Int) throws -> CBORValue {
        guard depth <= maxDepth else {
            throw WebAuthnError.invalidCBOR("CBOR nesting exceeds maximum depth \(maxDepth)")
        }
        guard offset < bytes.count else {
            throw WebAuthnError.invalidCBOR("Unexpected end of input")
        }
        let initial = bytes[offset]
        offset += 1
        let major = initial >> 5
        let additional = initial & 0x1F

        switch major {
        case 0:
            let val = try readUInt(additional: additional, bytes: bytes, offset: &offset)
            return .unsigned(val)
        case 1:
            let val = try readUInt(additional: additional, bytes: bytes, offset: &offset)
            guard val <= UInt64(Int64.max) else {
                throw WebAuthnError.invalidCBOR("Negative integer overflow")
            }
            return .negative(-1 - Int64(val))
        case 2:
            let rawCount = try readUInt(additional: additional, bytes: bytes, offset: &offset)
            let remaining = UInt64(bytes.count - offset)
            guard rawCount <= remaining else {
                throw WebAuthnError.invalidCBOR("Byte string truncated or length overflow")
            }
            let count = Int(rawCount)
            let slice = Data(bytes[offset..<(offset + count)])
            offset += count
            return .bytes(slice)
        case 3:
            let rawCount = try readUInt(additional: additional, bytes: bytes, offset: &offset)
            let remaining = UInt64(bytes.count - offset)
            guard rawCount <= remaining else {
                throw WebAuthnError.invalidCBOR("Text string truncated or length overflow")
            }
            let count = Int(rawCount)
            guard let text = String(bytes: bytes[offset..<(offset + count)], encoding: .utf8) else {
                throw WebAuthnError.invalidCBOR("Invalid UTF-8 text")
            }
            offset += count
            return .text(text)
        case 4:
            let rawCount = try readUInt(additional: additional, bytes: bytes, offset: &offset)
            let remaining = UInt64(bytes.count - offset)
            guard rawCount <= remaining else {
                throw WebAuthnError.invalidCBOR("Array count exceeds remaining input")
            }
            let count = Int(rawCount)
            var result: [CBORValue] = []
            result.reserveCapacity(min(count, 64))
            for _ in 0..<count {
                result.append(try decodeValue(bytes, offset: &offset, depth: depth + 1))
            }
            return .array(result)
        case 5:
            let rawCount = try readUInt(additional: additional, bytes: bytes, offset: &offset)
            let remaining = UInt64(bytes.count - offset)
            guard rawCount <= remaining / 2 else {
                throw WebAuthnError.invalidCBOR("Map count exceeds remaining input")
            }
            let count = Int(rawCount)
            var pairs: [(CBORValue, CBORValue)] = []
            pairs.reserveCapacity(min(count, 64))
            for _ in 0..<count {
                let k = try decodeValue(bytes, offset: &offset, depth: depth + 1)
                let v = try decodeValue(bytes, offset: &offset, depth: depth + 1)
                pairs.append((k, v))
            }
            return .map(pairs)
        case 6:
            _ = try readUInt(additional: additional, bytes: bytes, offset: &offset)
            throw WebAuthnError.invalidCBOR("Unsupported CBOR semantic tag (major type 6)")
        case 7:
            switch additional {
            case 20: return .bool(false)
            case 21: return .bool(true)
            case 22, 23: return .null
            default:
                throw WebAuthnError.invalidCBOR("Unsupported simple value \(additional)")
            }
        default:
            throw WebAuthnError.invalidCBOR("Unsupported major type \(major)")
        }
    }

    private static func readUInt(additional: UInt8, bytes: [UInt8], offset: inout Int) throws -> UInt64 {
        if additional < 24 {
            return UInt64(additional)
        }
        let width: Int
        switch additional {
        case 24: width = 1
        case 25: width = 2
        case 26: width = 4
        case 27: width = 8
        default:
            throw WebAuthnError.invalidCBOR("Indefinite length or reserved additional info \(additional)")
        }
        guard offset + width <= bytes.count else {
            throw WebAuthnError.invalidCBOR("Truncated integer")
        }
        var value: UInt64 = 0
        for i in 0..<width {
            value = (value << 8) | UInt64(bytes[offset + i])
        }
        offset += width
        return value
    }

    /// Encodes a COSE_Key ES256 (P-256) map from an uncompressed 65-byte X9.63 public key (`0x04 || x || y`).
    public static func encodeCOSEES256PublicKey(x963: Data) throws -> Data {
        guard x963.count == 65, x963.first == 0x04 else {
            throw WebAuthnError.unsupportedCOSEKey("Expected 65-byte uncompressed P-256 X9.63 key")
        }
        let x = x963.subdata(in: 1..<33)
        let y = x963.subdata(in: 33..<65)
        return encode(.map([
            (.unsigned(1), .unsigned(2)),   // kty: EC2
            (.unsigned(3), .negative(-7)),  // alg: ES256
            (.negative(-1), .unsigned(1)),  // crv: P-256
            (.negative(-2), .bytes(x)),     // x
            (.negative(-3), .bytes(y)),     // y
        ]))
    }

    public static func encode(_ value: CBORValue) -> Data {
        var out = Data()
        encodeInto(value, &out)
        return out
    }

    private static func encodeInto(_ value: CBORValue, _ out: inout Data) {
        switch value {
        case let .unsigned(u):
            appendHeader(major: 0, value: u, to: &out)
        case let .negative(n):
            let encoded = UInt64(-1 - n)
            appendHeader(major: 1, value: encoded, to: &out)
        case let .bytes(data):
            appendHeader(major: 2, value: UInt64(data.count), to: &out)
            out.append(data)
        case let .text(str):
            let utf8 = Data(str.utf8)
            appendHeader(major: 3, value: UInt64(utf8.count), to: &out)
            out.append(utf8)
        case let .array(items):
            appendHeader(major: 4, value: UInt64(items.count), to: &out)
            for item in items { encodeInto(item, &out) }
        case let .map(pairs):
            appendHeader(major: 5, value: UInt64(pairs.count), to: &out)
            for (k, v) in pairs {
                encodeInto(k, &out)
                encodeInto(v, &out)
            }
        case let .bool(flag):
            out.append(flag ? 0xF5 : 0xF4)
        case .null:
            out.append(0xF6)
        }
    }

    private static func appendHeader(major: UInt8, value: UInt64, to out: inout Data) {
        let prefix = major << 5
        if value < 24 {
            out.append(prefix | UInt8(value))
        } else if value <= UInt64(UInt8.max) {
            out.append(prefix | 24)
            out.append(UInt8(value))
        } else if value <= UInt64(UInt16.max) {
            out.append(prefix | 25)
            var be = UInt16(value).bigEndian
            out.append(Data(bytes: &be, count: 2))
        } else if value <= UInt64(UInt32.max) {
            out.append(prefix | 26)
            var be = UInt32(value).bigEndian
            out.append(Data(bytes: &be, count: 4))
        } else {
            out.append(prefix | 27)
            var be = value.bigEndian
            out.append(Data(bytes: &be, count: 8))
        }
    }
}

/// Parsed WebAuthn authenticatorData structure.
public struct WebAuthnAuthenticatorData: Equatable, Sendable {
    public let rpIDHash: Data
    public let flags: UInt8
    public let signCount: UInt32
    public let credentialID: Data?
    public let credentialPublicKeyCOSE: Data?

    public var isUserPresent: Bool { (flags & 0x01) != 0 }
    public var isUserVerified: Bool { (flags & 0x04) != 0 }
    public var hasAttestedCredentialData: Bool { (flags & 0x40) != 0 }

    public static func parse(_ data: Data) throws -> WebAuthnAuthenticatorData {
        let bytes = Array(data)
        guard bytes.count >= 37 else {
            throw WebAuthnError.invalidAuthenticatorData
        }
        let rpIDHash = Data(bytes[0..<32])
        let flags = bytes[32]
        let signCount = (UInt32(bytes[33]) << 24)
            | (UInt32(bytes[34]) << 16)
            | (UInt32(bytes[35]) << 8)
            | UInt32(bytes[36])

        var credentialID: Data?
        var coseBytes: Data?

        if (flags & 0x40) != 0 {
            // 16-byte AAGUID + 2-byte credentialIdLength
            guard bytes.count >= 55 else {
                throw WebAuthnError.missingAttestedCredentialData
            }
            let credIDLen = (Int(bytes[53]) << 8) | Int(bytes[54])
            let credIDEnd = 55 + credIDLen
            guard credIDLen > 0, credIDEnd < bytes.count else {
                throw WebAuthnError.missingAttestedCredentialData
            }
            credentialID = Data(bytes[55..<credIDEnd])

            var coseOffset = credIDEnd
            _ = try CBORCodec.decodePrefix(bytes, offset: &coseOffset)
            coseBytes = Data(bytes[credIDEnd..<coseOffset])
        }

        return WebAuthnAuthenticatorData(
            rpIDHash: rpIDHash,
            flags: flags,
            signCount: signCount,
            credentialID: credentialID,
            credentialPublicKeyCOSE: coseBytes
        )
    }
}

/// Thread-safe, single-use 256-bit WebAuthn challenge manager.
public final class WebAuthnChallengeStore: @unchecked Sendable {
    private let lock = NSLock()
    private var active: [String: Date] = [:]
    private let now: @Sendable () -> Date

    public init(now: @escaping @Sendable () -> Date = { Date() }) {
        self.now = now
    }

    public func issueChallenge(ttlSeconds: TimeInterval = 300) throws -> String {
        let token = try TOTPAuth.randomURLSafeToken(byteCount: 32)
        let expiresAt = now().addingTimeInterval(ttlSeconds)
        lock.lock()
        pruneLocked(asOf: now())
        active[token] = expiresAt
        lock.unlock()
        return token
    }

    /// Atomically consumes a challenge so it can never be replayed.
    public func consumeChallenge(_ challenge: String) -> Bool {
        let currentTime = now()
        lock.lock()
        defer { lock.unlock() }
        pruneLocked(asOf: currentTime)
        guard let expiresAt = active.removeValue(forKey: challenge) else {
            return false
        }
        return currentTime < expiresAt
    }

    private func pruneLocked(asOf now: Date) {
        active = active.filter { _, expiresAt in now < expiresAt }
    }
}

/// Pure-Swift CryptoKit WebAuthn FIDO2 registration and assertion verifier (ES256 / P-256).
public enum WebAuthnVerifier {
    private struct ClientData: Decodable {
        let type: String
        let challenge: String
        let origin: String
        let crossOrigin: Bool?
    }

    /// Extracts a `P256.Signing.PublicKey` from a COSE_Key CBOR map (`kty=2, alg=-7, crv=1, x, y`).
    public static func extractP256PublicKey(fromCOSE coseData: Data) throws -> P256.Signing.PublicKey {
        let cbor = try CBORCodec.decode(coseData)
        guard cbor.mapValue(forKey: .unsigned(1))?.intValue == 2 else {
            throw WebAuthnError.unsupportedCOSEKey("Expected EC2 key type (kty=2)")
        }
        guard cbor.mapValue(forKey: .unsigned(3))?.intValue == -7 else {
            throw WebAuthnError.unsupportedCOSEKey("Expected ES256 algorithm (alg=-7)")
        }
        guard cbor.mapValue(forKey: .negative(-1))?.intValue == 1 else {
            throw WebAuthnError.unsupportedCOSEKey("Expected P-256 curve (crv=1)")
        }
        guard let x = cbor.mapValue(forKey: .negative(-2))?.bytesValue, x.count == 32,
              let y = cbor.mapValue(forKey: .negative(-3))?.bytesValue, y.count == 32
        else {
            throw WebAuthnError.unsupportedCOSEKey("Missing or invalid 32-byte P-256 coordinates")
        }

        var x963 = Data([0x04])
        x963.append(x)
        x963.append(y)
        do {
            return try P256.Signing.PublicKey(x963Representation: x963)
        } catch {
            throw WebAuthnError.unsupportedCOSEKey("Invalid P-256 public key point")
        }
    }

    public static func verifyRegistration(
        attestationObject: Data,
        clientDataJSON: Data,
        expectedChallenge: String,
        expectedOrigin: String,
        expectedRPID: String,
        requireUserVerification: Bool = true,
        label: String,
        createdAt: Date = Date()
    ) throws -> PasskeyCredentialDescriptor {
        try validateClientData(
            clientDataJSON,
            expectedType: "webauthn.create",
            expectedChallenge: expectedChallenge,
            expectedOrigin: expectedOrigin
        )

        let attestation = try CBORCodec.decode(attestationObject)
        guard let authDataBytes = attestation.mapValue(forKey: .text("authData"))?.bytesValue else {
            throw WebAuthnError.invalidAuthenticatorData
        }

        let authData = try WebAuthnAuthenticatorData.parse(authDataBytes)
        try validateAuthenticatorFlagsAndRPID(
            authData: authData,
            expectedRPID: expectedRPID,
            requireUserVerification: requireUserVerification
        )

        guard let credentialID = authData.credentialID,
              let coseBytes = authData.credentialPublicKeyCOSE else {
            throw WebAuthnError.missingAttestedCredentialData
        }

        // Ensure the COSE key is a valid ES256 P-256 key.
        _ = try extractP256PublicKey(fromCOSE: coseBytes)

        return PasskeyCredentialDescriptor(
            credentialID: credentialID,
            rpID: expectedRPID,
            publicKeyCOSE: coseBytes,
            signCount: authData.signCount,
            label: label,
            createdAt: createdAt
        )
    }

    public static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func verifyAssertion(
        credential: PasskeyCredentialDescriptor,
        authenticatorData: Data,
        clientDataJSON: Data,
        signature: Data,
        expectedChallenge: String,
        expectedOrigin: String,
        expectedRPID: String,
        requireUserVerification: Bool = true
    ) throws -> UInt32 {
        let publicKey = try extractP256PublicKey(fromCOSE: credential.publicKeyCOSE)
        return try verifyAssertion(
            publicKey: publicKey,
            storedSignCount: credential.signCount,
            authenticatorData: authenticatorData,
            clientDataJSON: clientDataJSON,
            signature: signature,
            expectedChallenge: expectedChallenge,
            expectedOrigin: expectedOrigin,
            expectedRPID: expectedRPID,
            requireUserVerification: requireUserVerification
        )
    }

    public static func verifyAssertion(
        publicKeyX963: Data,
        storedSignCount: UInt32 = 0,
        authenticatorData: Data,
        clientDataJSON: Data,
        signature: Data,
        expectedChallenge: String,
        expectedOrigin: String,
        expectedRPID: String,
        requireUserVerification: Bool = true
    ) throws -> UInt32 {
        let publicKey: P256.Signing.PublicKey
        do {
            publicKey = try P256.Signing.PublicKey(x963Representation: publicKeyX963)
        } catch {
            throw WebAuthnError.unsupportedCOSEKey("Invalid P-256 x963 public key")
        }
        return try verifyAssertion(
            publicKey: publicKey,
            storedSignCount: storedSignCount,
            authenticatorData: authenticatorData,
            clientDataJSON: clientDataJSON,
            signature: signature,
            expectedChallenge: expectedChallenge,
            expectedOrigin: expectedOrigin,
            expectedRPID: expectedRPID,
            requireUserVerification: requireUserVerification
        )
    }

    private static func verifyAssertion(
        publicKey: P256.Signing.PublicKey,
        storedSignCount: UInt32,
        authenticatorData: Data,
        clientDataJSON: Data,
        signature: Data,
        expectedChallenge: String,
        expectedOrigin: String,
        expectedRPID: String,
        requireUserVerification: Bool
    ) throws -> UInt32 {
        try validateClientData(
            clientDataJSON,
            expectedType: "webauthn.get",
            expectedChallenge: expectedChallenge,
            expectedOrigin: expectedOrigin
        )

        let authData = try WebAuthnAuthenticatorData.parse(authenticatorData)
        try validateAuthenticatorFlagsAndRPID(
            authData: authData,
            expectedRPID: expectedRPID,
            requireUserVerification: requireUserVerification
        )

        // SignCount rollback detection (allows 0 -> 0 for synced iCloud Passkeys per WebAuthn Level 2/3).
        if storedSignCount > 0 || authData.signCount > 0 {
            guard authData.signCount > storedSignCount else {
                throw WebAuthnError.signCountRollback(stored: storedSignCount, received: authData.signCount)
            }
        }

        let clientDataHash = Data(SHA256.hash(data: clientDataJSON))
        var signedPayload = Data(authenticatorData)
        signedPayload.append(clientDataHash)

        let ecdsaSignature: P256.Signing.ECDSASignature
        do {
            ecdsaSignature = try P256.Signing.ECDSASignature(derRepresentation: signature)
        } catch {
            throw WebAuthnError.invalidSignature
        }

        guard publicKey.isValidSignature(ecdsaSignature, for: signedPayload) else {
            throw WebAuthnError.invalidSignature
        }

        return authData.signCount
    }

    private static func validateClientData(
        _ clientDataJSON: Data,
        expectedType: String,
        expectedChallenge: String,
        expectedOrigin: String
    ) throws {
        guard let decoded = try? JSONDecoder().decode(ClientData.self, from: clientDataJSON) else {
            throw WebAuthnError.invalidClientDataJSON
        }
        guard decoded.type == expectedType else {
            throw WebAuthnError.invalidType(expected: expectedType, actual: decoded.type)
        }
        guard TOTPAuth.constantTimeEqual(decoded.challenge, expectedChallenge) else {
            throw WebAuthnError.challengeMismatch
        }
        guard decoded.origin.lowercased() == expectedOrigin.lowercased() else {
            throw WebAuthnError.originMismatch(expected: expectedOrigin, actual: decoded.origin)
        }
        if decoded.crossOrigin == true {
            throw WebAuthnError.crossOriginNotAllowed
        }
    }

    private static func validateAuthenticatorFlagsAndRPID(
        authData: WebAuthnAuthenticatorData,
        expectedRPID: String,
        requireUserVerification: Bool
    ) throws {
        let expectedHash = Data(SHA256.hash(data: Data(expectedRPID.utf8)))
        guard TOTPAuth.constantTimeEqual(authData.rpIDHash, expectedHash) else {
            throw WebAuthnError.rpIDHashMismatch
        }
        guard authData.isUserPresent else {
            throw WebAuthnError.userNotPresent
        }
        if requireUserVerification {
            guard authData.isUserVerified else {
                throw WebAuthnError.userNotVerified
            }
        }
    }
}
