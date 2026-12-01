import CryptoKit
import Foundation
import Security

public enum DeviceKeyError: Error, Equatable, CustomStringConvertible {
    case keyGenerationFailed(String)
    case publicKeyExportFailed
    case signingFailed(String)
    case invalidPublicKey

    public var description: String {
        switch self {
        case let .keyGenerationFailed(reason):
            return "Failed to create P-256 device key: \(reason)"
        case .publicKeyExportFailed:
            return "Failed to export P-256 public key."
        case let .signingFailed(reason):
            return "Failed to sign payload with P-256 device key: \(reason)"
        case .invalidPublicKey:
            return "Invalid P-256 X9.63 public key."
        }
    }
}

/// Abstract P-256 device signing key provider (Secure Enclave on real hardware, software CryptoKit on simulator/tests).
public protocol DeviceSigningKeyProvider: Sendable {
    var usesSecureEnclave: Bool { get }
    func publicKeyX963() throws -> Data
    func sign(_ payload: Data) throws -> Data
}

public extension DeviceSigningKeyProvider {
    static func verify(signatureDER: Data, for payload: Data, publicKeyX963: Data) -> Bool {
        guard let publicKey = try? P256.Signing.PublicKey(x963Representation: publicKeyX963),
              let signature = try? P256.Signing.ECDSASignature(derRepresentation: signatureDER)
        else {
            return false
        }
        return publicKey.isValidSignature(signature, for: payload)
    }
}

/// Software P-256 signing key provider backed by CryptoKit (used on simulators and unit tests).
public final class SoftwareDeviceKeyProvider: DeviceSigningKeyProvider, @unchecked Sendable {
    private let privateKey: P256.Signing.PrivateKey
    public var usesSecureEnclave: Bool { false }

    public init(privateKey: P256.Signing.PrivateKey = P256.Signing.PrivateKey()) {
        self.privateKey = privateKey
    }

    public func publicKeyX963() throws -> Data {
        privateKey.publicKey.x963Representation
    }

    public func sign(_ payload: Data) throws -> Data {
        do {
            let signature = try privateKey.signature(for: payload)
            return signature.derRepresentation
        } catch {
            throw DeviceKeyError.signingFailed(error.localizedDescription)
        }
    }
}

/// Hardware-backed Secure Enclave P-256 device signing key (`kSecAttrTokenIDSecureEnclave` + `.userPresence` + `.privateKeyUsage`).
/// Automatically falls back to `SoftwareDeviceKeyProvider` on simulators or devices without Secure Enclave.
public final class SecureEnclaveDeviceKeyProvider: DeviceSigningKeyProvider, @unchecked Sendable {
    public let keyTag: String
    private let lock = NSLock()
    private var softwareFallback: SoftwareDeviceKeyProvider?
    public private(set) var usesSecureEnclave: Bool = false

    public init(keyTag: String = "io.kc-secret.device-key.p256") {
        self.keyTag = keyTag
    }

    public func publicKeyX963() throws -> Data {
        if let secKey = try? loadOrCreateSecureEnclaveKey(),
           let pubKey = SecKeyCopyPublicKey(secKey),
           let cfData = SecKeyCopyExternalRepresentation(pubKey, nil) as Data? {
            return cfData
        }
        return try fallbackProvider().publicKeyX963()
    }

    public func sign(_ payload: Data) throws -> Data {
        if let secKey = try? loadOrCreateSecureEnclaveKey() {
            var error: Unmanaged<CFError>?
            guard let sig = SecKeyCreateSignature(
                secKey,
                .ecdsaSignatureMessageX962SHA256,
                payload as CFData,
                &error
            ) as Data? else {
                let reason = error?.takeRetainedValue().localizedDescription ?? "Unknown SecKey error"
                throw DeviceKeyError.signingFailed(reason)
            }
            return sig
        }
        return try fallbackProvider().sign(payload)
    }

    private func fallbackProvider() -> SoftwareDeviceKeyProvider {
        lock.lock()
        defer { lock.unlock() }
        if let existing = softwareFallback {
            return existing
        }
        let created = SoftwareDeviceKeyProvider()
        softwareFallback = created
        usesSecureEnclave = false
        return created
    }

    private func loadOrCreateSecureEnclaveKey() throws -> SecKey {
        guard SecureEnclave.isAvailable else {
            throw DeviceKeyError.keyGenerationFailed("Secure Enclave unavailable")
        }

        let tagData = Data(keyTag.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tagData,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        if SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
           let existing = item {
            lock.lock()
            usesSecureEnclave = true
            lock.unlock()
            return existing as! SecKey
        }

        var accessError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.userPresence, .privateKeyUsage],
            &accessError
        ) else {
            throw DeviceKeyError.keyGenerationFailed(
                accessError?.takeRetainedValue().localizedDescription ?? "SecAccessControl creation failed"
            )
        }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tagData,
                kSecAttrAccessControl as String: accessControl,
            ],
        ]

        var createError: Unmanaged<CFError>?
        guard let created = SecKeyCreateRandomKey(attributes as CFDictionary, &createError) else {
            throw DeviceKeyError.keyGenerationFailed(
                createError?.takeRetainedValue().localizedDescription ?? "SecKeyCreateRandomKey failed"
            )
        }
        lock.lock()
        usesSecureEnclave = true
        lock.unlock()
        return created
    }
}

/// Computes a deterministic 6-digit Short Authentication String (SAS) for TOFU Mac <-> iPhone pairing verification.
public enum PairingSASGenerator {
    public static func compute6DigitSAS(
        macPublicKey: Data,
        iosPublicKey: Data,
        pairingID: UUID
    ) -> String {
        var hasher = SHA256()
        hasher.update(data: Data("kc-secret-pairing-sas-v2|".utf8))
        hasher.update(data: macPublicKey)
        hasher.update(data: Data("|".utf8))
        hasher.update(data: iosPublicKey)
        hasher.update(data: Data("|".utf8))
        hasher.update(data: Data(pairingID.uuidString.utf8))
        let digest = Array(hasher.finalize())
        let value = (UInt32(digest[0]) << 24)
            | (UInt32(digest[1]) << 16)
            | (UInt32(digest[2]) << 8)
            | UInt32(digest[3])
        return String(format: "%06u", value % 1_000_000)
    }
}
