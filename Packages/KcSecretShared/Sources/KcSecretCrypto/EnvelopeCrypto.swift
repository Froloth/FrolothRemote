import CryptoKit
import Darwin
import Foundation
import KcSecretDomain

public enum EnvelopeCryptoError: Error, Equatable, CustomStringConvertible {
    case unsupportedVersion(Int)
    case invalidMasterKeyLength(expected: Int, actual: Int)
    case invalidCiphertext
    case encryptionFailed
    case decryptionFailed
    case invalidPublicKey
    case emptyAAD

    public var description: String {
        switch self {
        case let .unsupportedVersion(version):
            return "Unsupported encrypted envelope version: \(version)."
        case let .invalidMasterKeyLength(expected, actual):
            return "Invalid master key length: expected \(expected) bytes, got \(actual)."
        case .invalidCiphertext:
            return "Malformed ciphertext payload."
        case .encryptionFailed:
            return "Failed to encrypt secret payload."
        case .decryptionFailed:
            return "Failed to decrypt secret payload (wrong key or tampered data)."
        case .invalidPublicKey:
            return "Invalid Curve25519 peer public key."
        case .emptyAAD:
            return "E2EE channel encryption requires non-empty authenticated context."
        }
    }
}

/// Safe memory zeroization helper backed by `memset_s`.
public enum MemoryZeroizer {
    public static func zeroize(_ bytes: inout [UInt8]) {
        guard !bytes.isEmpty else { return }
        let count = bytes.count
        bytes.withUnsafeMutableBytes { rawBuffer in
            if let base = rawBuffer.baseAddress {
                _ = memset_s(base, count, 0, count)
            }
        }
        bytes.removeAll(keepingCapacity: false)
    }

    public static func zeroize(_ data: inout Data) {
        guard !data.isEmpty else { return }
        let count = data.count
        data.withUnsafeMutableBytes { rawBuffer in
            if let base = rawBuffer.baseAddress {
                _ = memset_s(base, count, 0, count)
            }
        }
        data.removeAll(keepingCapacity: false)
    }
}

/// Immutable security-critical metadata bound into AEAD AAD so tampering with plaintext
/// vault metadata (`authLevel`, `oneTime`, `expiresAt`, `domain`, `title`) fails decryption,
/// while sync conflict copies preserve decryptability.
public struct ImmutableAADHeader: Codable, Equatable, Sendable {
    public let recordID: UUID
    public let envKey: String?
    public let title: String
    public let domain: String?
    public let username: String?
    public let authLevel: SecretAuthLevel
    public let oneTime: Bool
    public let expiresAtEpoch: Int64?

    public init(
        recordID: UUID,
        envKey: String?,
        title: String,
        domain: String?,
        username: String?,
        authLevel: SecretAuthLevel,
        oneTime: Bool,
        expiresAtEpoch: Int64?
    ) {
        self.recordID = recordID
        self.envKey = envKey
        self.title = title
        self.domain = domain
        self.username = username
        self.authLevel = authLevel
        self.oneTime = oneTime
        self.expiresAtEpoch = expiresAtEpoch
    }

    public init(from metadata: SecretRecordMetadata) {
        self.recordID = metadata.id
        self.envKey = metadata.envKey
        self.title = metadata.title
        self.domain = metadata.domain
        self.username = metadata.username
        self.authLevel = metadata.policy.authLevel
        self.oneTime = metadata.policy.oneTime
        self.expiresAtEpoch = metadata.policy.expiresAt.map { Int64($0.timeIntervalSince1970.rounded()) }
    }

    public func canonicalBytes() -> Data {
        var out = Data("kc-aad-v2".utf8)
        appendLengthPrefixed(recordID.uuidString, to: &out)
        appendOptionalLengthPrefixed(envKey, to: &out)
        appendLengthPrefixed(title, to: &out)
        appendOptionalLengthPrefixed(domain, to: &out)
        appendOptionalLengthPrefixed(username, to: &out)
        appendLengthPrefixed(authLevel.rawValue, to: &out)
        out.append(oneTime ? 1 : 0)
        if let expiresAtEpoch {
            out.append(1)
            var be = Int64(expiresAtEpoch).bigEndian
            out.append(Data(bytes: &be, count: 8))
        } else {
            out.append(0)
        }
        return out
    }

    public func digest() -> Data {
        Data(SHA256.hash(data: canonicalBytes()))
    }

    private func appendOptionalLengthPrefixed(_ value: String?, to out: inout Data) {
        if let value {
            out.append(1)
            appendLengthPrefixed(value, to: &out)
        } else {
            out.append(0)
        }
    }

    private func appendLengthPrefixed(_ value: String, to out: inout Data) {
        let utf8 = Data(value.utf8)
        var len = UInt32(utf8.count).bigEndian
        out.append(Data(bytes: &len, count: 4))
        out.append(utf8)
    }
}

/// Per-item envelope ciphertext: a random 256-bit DEK encrypts the secret payload,
/// and a Keyring Master Key wraps the DEK, both authenticated with AES-256-GCM + AAD.
public struct EncryptedEnvelope: Codable, Equatable, Sendable {
    public static let currentVersion = 1
    public static let v2Version = 2
    public static let defaultAlgorithm = "AES-256-GCM-ENVELOPE"

    public let version: Int
    public let algorithm: String
    public let masterKeyID: UUID?
    public let aadHeader: ImmutableAADHeader?
    public let wrappedDEK: Data
    public let ciphertext: Data

    enum CodingKeys: String, CodingKey {
        case version
        case algorithm
        case masterKeyID
        case aadHeader
        case wrappedDEK
        case ciphertext
    }

    public init(
        version: Int = EncryptedEnvelope.currentVersion,
        algorithm: String = EncryptedEnvelope.defaultAlgorithm,
        masterKeyID: UUID? = nil,
        aadHeader: ImmutableAADHeader? = nil,
        wrappedDEK: Data,
        ciphertext: Data
    ) {
        self.version = version
        self.algorithm = algorithm
        self.masterKeyID = masterKeyID
        self.aadHeader = aadHeader
        self.wrappedDEK = wrappedDEK
        self.ciphertext = ciphertext
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.version = try c.decode(Int.self, forKey: .version)
        self.algorithm = try c.decode(String.self, forKey: .algorithm)
        self.masterKeyID = try c.decodeIfPresent(UUID.self, forKey: .masterKeyID)
        self.aadHeader = try c.decodeIfPresent(ImmutableAADHeader.self, forKey: .aadHeader)
        self.wrappedDEK = try c.decode(Data.self, forKey: .wrappedDEK)
        self.ciphertext = try c.decode(Data.self, forKey: .ciphertext)
    }
}

/// Envelope encryption primitives using Apple CryptoKit (AES-256-GCM).
public enum EnvelopeCrypto {
    public static let keyByteCount = 32

    public static func generateMasterKey() -> SymmetricKey {
        SymmetricKey(size: .bits256)
    }

    public static func masterKey(from data: Data) throws -> SymmetricKey {
        guard data.count == keyByteCount else {
            throw EnvelopeCryptoError.invalidMasterKeyLength(expected: keyByteCount, actual: data.count)
        }
        return SymmetricKey(data: data)
    }

    public static func exportMasterKey(_ key: SymmetricKey) -> Data {
        key.withUnsafeBytes { Data($0) }
    }

    public static func seal(
        plaintext: Data,
        masterKey: SymmetricKey,
        aad: Data
    ) throws -> EncryptedEnvelope {
        try sealInternal(
            plaintext: plaintext,
            masterKey: masterKey,
            aad: aad,
            version: EncryptedEnvelope.currentVersion,
            masterKeyID: nil,
            aadHeader: nil
        )
    }

    public static func sealV2(
        plaintext: Data,
        masterKey: SymmetricKey,
        masterKeyID: UUID,
        aadHeader: ImmutableAADHeader
    ) throws -> EncryptedEnvelope {
        try sealInternal(
            plaintext: plaintext,
            masterKey: masterKey,
            aad: aadHeader.canonicalBytes(),
            version: EncryptedEnvelope.v2Version,
            masterKeyID: masterKeyID,
            aadHeader: aadHeader
        )
    }

    private static func sealInternal(
        plaintext: Data,
        masterKey: SymmetricKey,
        aad: Data,
        version: Int,
        masterKeyID: UUID?,
        aadHeader: ImmutableAADHeader?
    ) throws -> EncryptedEnvelope {
        let dek = SymmetricKey(size: .bits256)
        var dekData = dek.withUnsafeBytes { Data($0) }
        defer { MemoryZeroizer.zeroize(&dekData) }

        do {
            let payloadSealed = try AES.GCM.seal(plaintext, using: dek, authenticating: aad)
            guard let payloadCombined = payloadSealed.combined else {
                throw EnvelopeCryptoError.encryptionFailed
            }

            let wrappedSealed = try AES.GCM.seal(dekData, using: masterKey, authenticating: aad)
            guard let wrappedCombined = wrappedSealed.combined else {
                throw EnvelopeCryptoError.encryptionFailed
            }

            return EncryptedEnvelope(
                version: version,
                algorithm: EncryptedEnvelope.defaultAlgorithm,
                masterKeyID: masterKeyID,
                aadHeader: aadHeader,
                wrappedDEK: wrappedCombined,
                ciphertext: payloadCombined
            )
        } catch let error as EnvelopeCryptoError {
            throw error
        } catch {
            throw EnvelopeCryptoError.encryptionFailed
        }
    }

    /// Unwraps ONLY the 32-byte item DEK without decrypting the secret payload.
    /// Used by authenticating remote devices in Zero-Key-When-Locked mode.
    public static func unwrapDEK(
        _ envelope: EncryptedEnvelope,
        masterKey: SymmetricKey,
        aad: Data
    ) throws -> Data {
        guard envelope.version == EncryptedEnvelope.currentVersion
                || envelope.version == EncryptedEnvelope.v2Version else {
            throw EnvelopeCryptoError.unsupportedVersion(envelope.version)
        }
        let effectiveAAD = envelope.aadHeader?.canonicalBytes() ?? aad
        if let header = envelope.aadHeader, !TOTPAuth.constantTimeEqual(header.canonicalBytes(), aad) {
            throw EnvelopeCryptoError.decryptionFailed
        }

        let wrappedBox: AES.GCM.SealedBox
        do {
            wrappedBox = try AES.GCM.SealedBox(combined: envelope.wrappedDEK)
        } catch {
            throw EnvelopeCryptoError.invalidCiphertext
        }

        let unwrappedDEKData: Data
        do {
            unwrappedDEKData = try AES.GCM.open(wrappedBox, using: masterKey, authenticating: effectiveAAD)
        } catch {
            throw EnvelopeCryptoError.decryptionFailed
        }

        guard unwrappedDEKData.count == keyByteCount else {
            var mutable = unwrappedDEKData
            MemoryZeroizer.zeroize(&mutable)
            throw EnvelopeCryptoError.decryptionFailed
        }
        return unwrappedDEKData
    }

    /// Opens an encrypted envelope payload directly using a single-item 32-byte DEK (Zero-Key-When-Locked).
    public static func openWithDEK(
        _ envelope: EncryptedEnvelope,
        dekData: Data,
        aad: Data
    ) throws -> Data {
        guard dekData.count == keyByteCount else {
            throw EnvelopeCryptoError.decryptionFailed
        }
        let dek = SymmetricKey(data: dekData)
        return try openWithDEK(envelope, dek: dek, aad: aad)
    }

    public static func openWithDEK(
        _ envelope: EncryptedEnvelope,
        dek: SymmetricKey,
        aad: Data
    ) throws -> Data {
        guard envelope.version == EncryptedEnvelope.currentVersion
                || envelope.version == EncryptedEnvelope.v2Version else {
            throw EnvelopeCryptoError.unsupportedVersion(envelope.version)
        }
        let effectiveAAD = envelope.aadHeader?.canonicalBytes() ?? aad
        if let header = envelope.aadHeader, !TOTPAuth.constantTimeEqual(header.canonicalBytes(), aad) {
            throw EnvelopeCryptoError.decryptionFailed
        }

        let payloadBox: AES.GCM.SealedBox
        do {
            payloadBox = try AES.GCM.SealedBox(combined: envelope.ciphertext)
        } catch {
            throw EnvelopeCryptoError.invalidCiphertext
        }

        do {
            return try AES.GCM.open(payloadBox, using: dek, authenticating: effectiveAAD)
        } catch {
            throw EnvelopeCryptoError.decryptionFailed
        }
    }

    public static func open(
        _ envelope: EncryptedEnvelope,
        masterKey: SymmetricKey,
        aad: Data
    ) throws -> Data {
        var unwrappedDEKData = try unwrapDEK(envelope, masterKey: masterKey, aad: aad)
        defer { MemoryZeroizer.zeroize(&unwrappedDEKData) }
        return try openWithDEK(envelope, dekData: unwrappedDEKData, aad: aad)
    }
}

/// RFC 9180 HPKE box wrapping a single unwrapped 32-byte DEK to a locked Mac's ephemeral X25519 key.
public struct HPKEDEKBox: Codable, Equatable, Sendable {
    public static let currentVersion = 1

    public let version: Int
    public let recordID: UUID
    public let masterKeyID: UUID?
    public let encapsulatedKey: Data
    public let ciphertext: Data

    public init(
        version: Int = HPKEDEKBox.currentVersion,
        recordID: UUID,
        masterKeyID: UUID?,
        encapsulatedKey: Data,
        ciphertext: Data
    ) {
        self.version = version
        self.recordID = recordID
        self.masterKeyID = masterKeyID
        self.encapsulatedKey = encapsulatedKey
        self.ciphertext = ciphertext
    }

    public func canonicalTranscriptBytes() -> Data {
        var out = Data("hpke-dek-v1".utf8)
        out.append(UInt8(version & 0xFF))
        out.append(Data(recordID.uuidString.utf8))
        out.append(Data((masterKeyID?.uuidString ?? "nil").utf8))
        out.append(Data(SHA256.hash(data: encapsulatedKey)))
        out.append(Data(SHA256.hash(data: ciphertext)))
        return out
    }
}

public enum HPKEDEKCrypto {
    public static let ciphersuite = HPKE.Ciphersuite(
        kem: .Curve25519_HKDF_SHA256,
        kdf: .HKDF_SHA256,
        aead: .AES_GCM_256
    )

    public static func sealDEK(
        dekData: Data,
        recordID: UUID,
        masterKeyID: UUID?,
        macEphemeralPublicKey: Data,
        requestDigest: Data,
        responderDeviceID: UUID
    ) throws -> HPKEDEKBox {
        guard dekData.count == EnvelopeCrypto.keyByteCount else {
            throw EnvelopeCryptoError.encryptionFailed
        }
        guard !requestDigest.isEmpty else {
            throw EnvelopeCryptoError.emptyAAD
        }
        let recipientKey: Curve25519.KeyAgreement.PublicKey
        do {
            recipientKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: macEphemeralPublicKey)
        } catch {
            throw EnvelopeCryptoError.invalidPublicKey
        }

        var payload = Data("dek1".utf8)
        payload.append(dekData)
        payload.append(Data(recordID.uuidString.utf8))
        defer { MemoryZeroizer.zeroize(&payload) }

        let info = Data("kc-secret-dek-release-v3".utf8) + requestDigest
        let aad = makeAAD(
            requestDigest: requestDigest,
            responderDeviceID: responderDeviceID,
            macEphemeralPublicKey: macEphemeralPublicKey,
            recordID: recordID
        )

        do {
            var sender = try HPKE.Sender(recipientKey: recipientKey, ciphersuite: ciphersuite, info: info)
            let ciphertext = try sender.seal(payload, authenticating: aad)
            return HPKEDEKBox(
                version: HPKEDEKBox.currentVersion,
                recordID: recordID,
                masterKeyID: masterKeyID,
                encapsulatedKey: sender.encapsulatedKey,
                ciphertext: ciphertext
            )
        } catch {
            throw EnvelopeCryptoError.encryptionFailed
        }
    }

    public static func openDEK(
        _ box: HPKEDEKBox,
        macEphemeralPrivateKey: Curve25519.KeyAgreement.PrivateKey,
        requestDigest: Data,
        responderDeviceID: UUID
    ) throws -> Data {
        guard box.version == HPKEDEKBox.currentVersion else {
            throw EnvelopeCryptoError.unsupportedVersion(box.version)
        }
        guard !requestDigest.isEmpty else {
            throw EnvelopeCryptoError.emptyAAD
        }
        let macPublicKeyData = macEphemeralPrivateKey.publicKey.rawRepresentation
        let info = Data("kc-secret-dek-release-v3".utf8) + requestDigest
        let aad = makeAAD(
            requestDigest: requestDigest,
            responderDeviceID: responderDeviceID,
            macEphemeralPublicKey: macPublicKeyData,
            recordID: box.recordID
        )

        var opened: Data
        do {
            var recipient = try HPKE.Recipient(
                privateKey: macEphemeralPrivateKey,
                ciphersuite: ciphersuite,
                info: info,
                encapsulatedKey: box.encapsulatedKey
            )
            opened = try recipient.open(box.ciphertext, authenticating: aad)
        } catch {
            throw EnvelopeCryptoError.decryptionFailed
        }
        defer { MemoryZeroizer.zeroize(&opened) }

        let prefix = Data("dek1".utf8)
        let recordBytes = Data(box.recordID.uuidString.utf8)
        let expectedLen = prefix.count + EnvelopeCrypto.keyByteCount + recordBytes.count
        guard opened.count == expectedLen,
              opened.prefix(prefix.count) == prefix,
              opened.suffix(recordBytes.count) == recordBytes else {
            throw EnvelopeCryptoError.decryptionFailed
        }
        let dekStart = prefix.count
        let dekEnd = dekStart + EnvelopeCrypto.keyByteCount
        return Data(opened[dekStart..<dekEnd])
    }

    private static func makeAAD(
        requestDigest: Data,
        responderDeviceID: UUID,
        macEphemeralPublicKey: Data,
        recordID: UUID
    ) -> Data {
        var aad = Data("kc-dek-aad-v3|".utf8)
        aad.append(requestDigest)
        aad.append(Data("|".utf8))
        aad.append(Data(responderDeviceID.uuidString.utf8))
        aad.append(Data("|".utf8))
        aad.append(macEphemeralPublicKey)
        aad.append(Data("|".utf8))
        aad.append(Data(recordID.uuidString.utf8))
        return aad
    }
}

/// End-to-end encrypted box for remote Mac <-> iPhone / Web handoff channels
/// using ephemeral X25519 + HKDF-SHA256 + AES-256-GCM.
public struct E2EESealedBox: Codable, Equatable, Sendable {
    public let version: Int
    public let ephemeralPublicKey: Data
    public let salt: Data
    public let ciphertext: Data

    public init(
        version: Int = 1,
        ephemeralPublicKey: Data,
        salt: Data,
        ciphertext: Data
    ) {
        self.version = version
        self.ephemeralPublicKey = ephemeralPublicKey
        self.salt = salt
        self.ciphertext = ciphertext
    }

    public func canonicalDigest() -> Data {
        var data = Data("e2ee-box-v1|".utf8)
        data.append(UInt8(version & 0xFF))
        data.append(ephemeralPublicKey)
        data.append(salt)
        data.append(ciphertext)
        return Data(SHA256.hash(data: data))
    }
}

public enum E2EEChannelCrypto {
    public static func generateKeyPair() -> Curve25519.KeyAgreement.PrivateKey {
        Curve25519.KeyAgreement.PrivateKey()
    }

    /// Context-bound peer encryption requiring explicit non-empty AAD.
    public static func sealForPeerBound(
        plaintext: Data,
        recipientPublicKeyData: Data,
        contextInfo: Data,
        aad: Data
    ) throws -> E2EESealedBox {
        guard !aad.isEmpty else {
            throw EnvelopeCryptoError.emptyAAD
        }
        return try sealForPeer(
            plaintext: plaintext,
            recipientPublicKeyData: recipientPublicKeyData,
            contextInfo: contextInfo,
            aad: aad
        )
    }

    public static func openFromPeerBound(
        _ box: E2EESealedBox,
        recipientPrivateKey: Curve25519.KeyAgreement.PrivateKey,
        contextInfo: Data,
        aad: Data
    ) throws -> Data {
        guard !aad.isEmpty else {
            throw EnvelopeCryptoError.emptyAAD
        }
        return try openFromPeer(
            box,
            recipientPrivateKey: recipientPrivateKey,
            contextInfo: contextInfo,
            aad: aad
        )
    }

    public static func sealForPeer(
        plaintext: Data,
        recipientPublicKeyData: Data,
        contextInfo: Data,
        aad: Data = Data()
    ) throws -> E2EESealedBox {
        let recipientPublicKey: Curve25519.KeyAgreement.PublicKey
        do {
            recipientPublicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: recipientPublicKeyData)
        } catch {
            throw EnvelopeCryptoError.invalidPublicKey
        }

        let ephemeralPrivateKey = Curve25519.KeyAgreement.PrivateKey()
        let salt = try TOTPAuth.randomBytes(count: 32)

        do {
            let sharedSecret = try ephemeralPrivateKey.sharedSecretFromKeyAgreement(with: recipientPublicKey)
            let symmetricKey = sharedSecret.hkdfDerivedSymmetricKey(
                using: SHA256.self,
                salt: salt,
                sharedInfo: contextInfo,
                outputByteCount: 32
            )
            let sealed = try AES.GCM.seal(plaintext, using: symmetricKey, authenticating: aad)
            guard let combined = sealed.combined else {
                throw EnvelopeCryptoError.encryptionFailed
            }
            return E2EESealedBox(
                version: 1,
                ephemeralPublicKey: ephemeralPrivateKey.publicKey.rawRepresentation,
                salt: salt,
                ciphertext: combined
            )
        } catch let error as EnvelopeCryptoError {
            throw error
        } catch {
            throw EnvelopeCryptoError.encryptionFailed
        }
    }

    public static func openFromPeer(
        _ box: E2EESealedBox,
        recipientPrivateKey: Curve25519.KeyAgreement.PrivateKey,
        contextInfo: Data,
        aad: Data = Data()
    ) throws -> Data {
        guard box.version == 1 else {
            throw EnvelopeCryptoError.unsupportedVersion(box.version)
        }

        let senderPublicKey: Curve25519.KeyAgreement.PublicKey
        do {
            senderPublicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: box.ephemeralPublicKey)
        } catch {
            throw EnvelopeCryptoError.invalidPublicKey
        }

        do {
            let sharedSecret = try recipientPrivateKey.sharedSecretFromKeyAgreement(with: senderPublicKey)
            let symmetricKey = sharedSecret.hkdfDerivedSymmetricKey(
                using: SHA256.self,
                salt: box.salt,
                sharedInfo: contextInfo,
                outputByteCount: 32
            )
            let sealedBox = try AES.GCM.SealedBox(combined: box.ciphertext)
            return try AES.GCM.open(sealedBox, using: symmetricKey, authenticating: aad)
        } catch {
            throw EnvelopeCryptoError.decryptionFailed
        }
    }
}
