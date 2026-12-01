import CryptoKit
import Darwin
import Foundation

public enum EnvelopeCryptoError: Error, Equatable, CustomStringConvertible {
    case unsupportedVersion(Int)
    case invalidMasterKeyLength(expected: Int, actual: Int)
    case invalidCiphertext
    case encryptionFailed
    case decryptionFailed
    case invalidPublicKey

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

/// Per-item envelope ciphertext: a random 256-bit DEK encrypts the secret payload,
/// and the Vault Master Key wraps the DEK, both authenticated with AES-256-GCM + AAD.
public struct EncryptedEnvelope: Codable, Equatable, Sendable {
    public static let currentVersion = 1
    public static let defaultAlgorithm = "AES-256-GCM-ENVELOPE"

    public let version: Int
    public let algorithm: String
    public let wrappedDEK: Data
    public let ciphertext: Data

    public init(
        version: Int = EncryptedEnvelope.currentVersion,
        algorithm: String = EncryptedEnvelope.defaultAlgorithm,
        wrappedDEK: Data,
        ciphertext: Data
    ) {
        self.version = version
        self.algorithm = algorithm
        self.wrappedDEK = wrappedDEK
        self.ciphertext = ciphertext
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
        let dek = SymmetricKey(size: .bits256)
        var dekBytes = dek.withUnsafeBytes { Array($0) }
        defer { MemoryZeroizer.zeroize(&dekBytes) }

        do {
            let payloadSealed = try AES.GCM.seal(plaintext, using: dek, authenticating: aad)
            guard let payloadCombined = payloadSealed.combined else {
                throw EnvelopeCryptoError.encryptionFailed
            }

            let wrappedSealed = try AES.GCM.seal(Data(dekBytes), using: masterKey, authenticating: aad)
            guard let wrappedCombined = wrappedSealed.combined else {
                throw EnvelopeCryptoError.encryptionFailed
            }

            return EncryptedEnvelope(
                version: EncryptedEnvelope.currentVersion,
                algorithm: EncryptedEnvelope.defaultAlgorithm,
                wrappedDEK: wrappedCombined,
                ciphertext: payloadCombined
            )
        } catch let error as EnvelopeCryptoError {
            throw error
        } catch {
            throw EnvelopeCryptoError.encryptionFailed
        }
    }

    public static func open(
        _ envelope: EncryptedEnvelope,
        masterKey: SymmetricKey,
        aad: Data
    ) throws -> Data {
        guard envelope.version == EncryptedEnvelope.currentVersion else {
            throw EnvelopeCryptoError.unsupportedVersion(envelope.version)
        }

        let wrappedBox: AES.GCM.SealedBox
        let payloadBox: AES.GCM.SealedBox
        do {
            wrappedBox = try AES.GCM.SealedBox(combined: envelope.wrappedDEK)
            payloadBox = try AES.GCM.SealedBox(combined: envelope.ciphertext)
        } catch {
            throw EnvelopeCryptoError.invalidCiphertext
        }

        var unwrappedDEKData: Data
        do {
            unwrappedDEKData = try AES.GCM.open(wrappedBox, using: masterKey, authenticating: aad)
        } catch {
            throw EnvelopeCryptoError.decryptionFailed
        }
        defer { MemoryZeroizer.zeroize(&unwrappedDEKData) }

        guard unwrappedDEKData.count == keyByteCount else {
            throw EnvelopeCryptoError.decryptionFailed
        }
        let dek = SymmetricKey(data: unwrappedDEKData)

        do {
            return try AES.GCM.open(payloadBox, using: dek, authenticating: aad)
        } catch {
            throw EnvelopeCryptoError.decryptionFailed
        }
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
}

public enum E2EEChannelCrypto {
    public static func generateKeyPair() -> Curve25519.KeyAgreement.PrivateKey {
        Curve25519.KeyAgreement.PrivateKey()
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
