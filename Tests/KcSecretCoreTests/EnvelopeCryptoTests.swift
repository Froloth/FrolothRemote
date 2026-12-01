import CryptoKit
import Foundation
import KcSecretCrypto
import Testing

@Suite("Envelope & E2EE Cryptography")
struct EnvelopeCryptoTests {
    @Test("EnvelopeCrypto seals and opens plaintext with per-item random DEK and AAD binding")
    func envelopeRoundTripAndTamperDetection() throws {
        let masterKey = EnvelopeCrypto.generateMasterKey()
        let wrongKey = EnvelopeCrypto.generateMasterKey()
        let plaintext = Data("sk-live-super-secret-value-987654321".utf8)
        let aad = Data("record-1|v1|STRIPE_KEY".utf8)

        let env1 = try EnvelopeCrypto.seal(plaintext: plaintext, masterKey: masterKey, aad: aad)
        let env2 = try EnvelopeCrypto.seal(plaintext: plaintext, masterKey: masterKey, aad: aad)

        // Fresh random DEK and nonce per seal -> ciphertexts must differ
        #expect(env1.wrappedDEK != env2.wrappedDEK)
        #expect(env1.ciphertext != env2.ciphertext)
        #expect(!env1.ciphertext.contains(plaintext))

        let opened = try EnvelopeCrypto.open(env1, masterKey: masterKey, aad: aad)
        #expect(opened == plaintext)

        // Wrong master key fails
        #expect(throws: EnvelopeCryptoError.decryptionFailed) {
            _ = try EnvelopeCrypto.open(env1, masterKey: wrongKey, aad: aad)
        }

        // Wrong AAD fails
        #expect(throws: EnvelopeCryptoError.decryptionFailed) {
            _ = try EnvelopeCrypto.open(env1, masterKey: masterKey, aad: Data("record-1|v2|STRIPE_KEY".utf8))
        }

        // Tampered ciphertext fails
        var tamperedBytes = Array(env1.ciphertext)
        tamperedBytes[tamperedBytes.count - 1] ^= 0xFF
        let tamperedEnv = EncryptedEnvelope(
            version: env1.version,
            algorithm: env1.algorithm,
            wrappedDEK: env1.wrappedDEK,
            ciphertext: Data(tamperedBytes)
        )
        #expect(throws: EnvelopeCryptoError.decryptionFailed) {
            _ = try EnvelopeCrypto.open(tamperedEnv, masterKey: masterKey, aad: aad)
        }
    }

    @Test("E2EEChannelCrypto seals for peer X25519 key and rejects wrong recipient or context")
    func e2eeChannelRoundTrip() throws {
        let recipientPrivate = E2EEChannelCrypto.generateKeyPair()
        let otherPrivate = E2EEChannelCrypto.generateKeyPair()
        let payload = Data("{\"approved\":true,\"secret\":\"token-xyz\"}".utf8)
        let context = Data("kc-secret-remote-approval-v2".utf8)

        let box = try E2EEChannelCrypto.sealForPeer(
            plaintext: payload,
            recipientPublicKeyData: recipientPrivate.publicKey.rawRepresentation,
            contextInfo: context
        )
        #expect(!box.ciphertext.contains(payload))

        let opened = try E2EEChannelCrypto.openFromPeer(
            box,
            recipientPrivateKey: recipientPrivate,
            contextInfo: context
        )
        #expect(opened == payload)

        #expect(throws: EnvelopeCryptoError.decryptionFailed) {
            _ = try E2EEChannelCrypto.openFromPeer(
                box,
                recipientPrivateKey: otherPrivate,
                contextInfo: context
            )
        }

        #expect(throws: EnvelopeCryptoError.decryptionFailed) {
            _ = try E2EEChannelCrypto.openFromPeer(
                box,
                recipientPrivateKey: recipientPrivate,
                contextInfo: Data("wrong-context".utf8)
            )
        }
    }

    @Test("MemoryZeroizer clears sensitive byte buffers")
    func memoryZeroizerClearsBuffers() {
        var bytes: [UInt8] = Array("top-secret-buffer".utf8)
        MemoryZeroizer.zeroize(&bytes)
        #expect(bytes.isEmpty)

        var data = Data("another-secret".utf8)
        MemoryZeroizer.zeroize(&data)
        #expect(data.isEmpty)
    }
}
