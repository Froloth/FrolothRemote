import CryptoKit
import Foundation
import KcSecretCrypto

/// Delivery mode for 1-time E2EE Sealed Drops crossing outside the local broker.
public enum SealedDropMode: String, Codable, Equatable, Sendable {
    case knownPeerHPKE = "known_peer_hpke"
    case externalHumanLink = "external_human_link"
}

public enum SealedDropStatus: String, Codable, Equatable, Sendable {
    case available
    case consumed
    case expired
}

public struct SealedDropDescriptor: Codable, Equatable, Sendable {
    public let dropID: UUID
    public let mode: SealedDropMode
    public let keyName: String
    public let recipientHint: String?
    public let createdAt: Date
    public let expiresAt: Date
    public let status: SealedDropStatus

    public init(
        dropID: UUID,
        mode: SealedDropMode,
        keyName: String,
        recipientHint: String? = nil,
        createdAt: Date,
        expiresAt: Date,
        status: SealedDropStatus
    ) {
        self.dropID = dropID
        self.mode = mode
        self.keyName = keyName
        self.recipientHint = recipientHint
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.status = status
    }
}

public enum SealedDropCrypto {
    public static let ciphersuite = HPKE.Ciphersuite(
        kem: .Curve25519_HKDF_SHA256,
        kdf: .HKDF_SHA256,
        aead: .AES_GCM_256
    )

    public static func makeAAD(dropID: UUID, expiresAt: Date, recipientHint: String?) -> Data {
        var data = Data("kc-sealed-drop-v3|".utf8)
        data.append(Data(dropID.uuidString.lowercased().utf8))
        data.append(Data("|".utf8))
        var expBE = Int64(floor(expiresAt.timeIntervalSince1970)).bigEndian
        data.append(Data(bytes: &expBE, count: 8))
        if let recipientHint, !recipientHint.isEmpty {
            data.append(Data("|".utf8))
            data.append(Data(recipientHint.utf8))
        }
        return data
    }

    /// Derives the server claim proof token from the URL fragment secret key without exposing the key itself.
    public static func deriveClaimToken(dropKey: Data, dropID: UUID) -> Data {
        let ikm = SymmetricKey(data: dropKey)
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: Data(dropID.uuidString.lowercased().utf8),
            info: Data("kc-secret-drop-claim-v1".utf8),
            outputByteCount: 32
        )
        return derived.withUnsafeBytes { Data($0) }
    }

    public static func hashClaimToken(_ claimToken: Data) -> Data {
        Data(SHA256.hash(data: claimToken))
    }

    public static func sealForKnownPeer(
        plaintext: Data,
        dropID: UUID,
        expiresAt: Date,
        recipientPublicKeyData: Data,
        recipientHint: String? = nil
    ) throws -> (encapsulatedKey: Data, ciphertext: Data) {
        let recipientKey: Curve25519.KeyAgreement.PublicKey
        do {
            recipientKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: recipientPublicKeyData)
        } catch {
            throw EnvelopeCryptoError.invalidPublicKey
        }
        let aad = makeAAD(dropID: dropID, expiresAt: expiresAt, recipientHint: recipientHint)
        var sender = try HPKE.Sender(
            recipientKey: recipientKey,
            ciphersuite: ciphersuite,
            info: Data("kc-secret-sealed-drop-peer-v3".utf8)
        )
        let ct = try sender.seal(plaintext, authenticating: aad)
        return (sender.encapsulatedKey, ct)
    }

    public static func openFromKnownPeer(
        encapsulatedKey: Data,
        ciphertext: Data,
        dropID: UUID,
        expiresAt: Date,
        recipientPrivateKey: Curve25519.KeyAgreement.PrivateKey,
        recipientHint: String? = nil
    ) throws -> Data {
        let aad = makeAAD(dropID: dropID, expiresAt: expiresAt, recipientHint: recipientHint)
        var recipient = try HPKE.Recipient(
            privateKey: recipientPrivateKey,
            ciphersuite: ciphersuite,
            info: Data("kc-secret-sealed-drop-peer-v3".utf8),
            encapsulatedKey: encapsulatedKey
        )
        return try recipient.open(ciphertext, authenticating: aad)
    }

    public static func sealForLink(
        plaintext: Data,
        dropID: UUID,
        expiresAt: Date,
        recipientHint: String? = nil
    ) throws -> (dropKey: Data, ciphertext: Data, claimTokenHash: Data) {
        var rawDropKey = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        defer { MemoryZeroizer.zeroize(&rawDropKey) }
        let dropKey = rawDropKey
        let symKey = SymmetricKey(data: dropKey)
        let aad = makeAAD(dropID: dropID, expiresAt: expiresAt, recipientHint: recipientHint)
        let sealed = try AES.GCM.seal(plaintext, using: symKey, authenticating: aad)
        guard let combined = sealed.combined else {
            throw EnvelopeCryptoError.encryptionFailed
        }
        var claimToken = deriveClaimToken(dropKey: dropKey, dropID: dropID)
        defer { MemoryZeroizer.zeroize(&claimToken) }
        let claimHash = hashClaimToken(claimToken)
        return (dropKey, combined, claimHash)
    }

    public static func openFromLink(
        ciphertext: Data,
        dropKey: Data,
        dropID: UUID,
        expiresAt: Date,
        recipientHint: String? = nil
    ) throws -> Data {
        guard dropKey.count == 32 else {
            throw EnvelopeCryptoError.decryptionFailed
        }
        let symKey = SymmetricKey(data: dropKey)
        let aad = makeAAD(dropID: dropID, expiresAt: expiresAt, recipientHint: recipientHint)
        let box = try AES.GCM.SealedBox(combined: ciphertext)
        return try AES.GCM.open(box, using: symKey, authenticating: aad)
    }

    public static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func base64URLDecode(_ string: String) -> Data? {
        var b64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = b64.count % 4
        if rem > 0 {
            b64 += String(repeating: "=", count: 4 - rem)
        }
        return Data(base64Encoded: b64)
    }
}
