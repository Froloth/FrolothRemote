import CommonCrypto
import CryptoKit
import Foundation
import Security

/// Cryptographic helpers for RFB authentication:
/// - Security Type 2 (VNC DES challenge-response, RFC 6143 §7.2.2)
/// - Security Type 30 (Apple Diffie-Hellman / ARD authentication)
public enum RFBCrypto: Sendable {
    // MARK: - Security Type 2: VNC Authentication (DES-ECB with bit-reversed key)

    /// Reverses the 8 bits of a single byte (RFC 6143 VNC DES key quirk).
    @inline(__always)
    public static func reverseBits(_ byte: UInt8) -> UInt8 {
        var b = byte
        b = ((b & 0xF0) >> 4) | ((b & 0x0F) << 4)
        b = ((b & 0xCC) >> 2) | ((b & 0x33) << 2)
        b = ((b & 0xAA) >> 1) | ((b & 0x55) << 1)
        return b
    }

    /// Derives the 8-byte VNC DES key from a password (truncated/zero-padded to 8 bytes, each byte bit-reversed).
    public static func vncDESKey(from password: String) -> Data {
        var key = [UInt8](repeating: 0, count: kCCKeySizeDES)
        let passwordBytes = Array(password.utf8)
        let copyCount = min(passwordBytes.count, kCCKeySizeDES)
        for i in 0..<copyCount {
            key[i] = reverseBits(passwordBytes[i])
        }
        return Data(key)
    }

    /// Encrypts the 16-byte VNC challenge with DES-ECB using the RFC 6143 bit-reversed password key.
    public static func vncAuthResponse(challenge: Data, password: String) throws -> Data {
        guard challenge.count == 16 else {
            throw RFBError.invalidData("VNC Auth challenge must be 16 bytes, got \(challenge.count)")
        }
        let key = vncDESKey(from: password)
        return try encryptECB(algorithm: CCAlgorithm(kCCAlgorithmDES), key: key, plaintext: challenge)
    }

    // MARK: - Security Type 30: Apple Diffie-Hellman (ARD)

    public struct AppleDHResult: Sendable, Equatable {
        /// 128-byte AES-128-ECB ciphertext of `[64-byte username][64-byte password]`.
        public let encryptedCredentials: Data
        /// Client DH public key (`g^a mod p`), big-endian left-padded to `keyLength` bytes.
        public let clientPublicKey: Data
        /// Shared DH secret (`serverPublicKey^a mod p`), big-endian left-padded to `keyLength` bytes.
        public let sharedSecret: Data
        /// 16-byte MD5 digest of `sharedSecret` used as the AES-128-ECB key.
        public let aesKey: Data

        /// Wire payload sent to server: `[128-byte ciphertext][clientPublicKey]`.
        public var wirePayload: Data {
            var data = Data(capacity: encryptedCredentials.count + clientPublicKey.count)
            data.append(encryptedCredentials)
            data.append(clientPublicKey)
            return data
        }
    }

    /// Builds the 128-byte ARD credentials block:
    /// `[64-byte zero-padded UTF-8 username][64-byte zero-padded UTF-8 password]`.
    public static func encodeARDCredentialsBlock(username: String, password: String) -> Data {
        var block = [UInt8](repeating: 0, count: 128)
        let userBytes = Array(username.utf8)
        let passBytes = Array(password.utf8)
        let userLen = min(userBytes.count, 64)
        let passLen = min(passBytes.count, 64)
        for i in 0..<userLen {
            block[i] = userBytes[i]
        }
        for i in 0..<passLen {
            block[64 + i] = passBytes[i]
        }
        return Data(block)
    }

    /// Performs the Apple Diffie-Hellman (ARD Security Type 30) key agreement and credential encryption.
    ///
    /// - Parameters:
    ///   - generator: Server DH generator `g` (`UInt16`).
    ///   - keyLength: Byte length of prime and public keys (typically 128 or 256).
    ///   - prime: Server DH prime `p` (`keyLength` bytes, big-endian).
    ///   - serverPublicKey: Server DH public key `B` (`keyLength` bytes, big-endian).
    ///   - username: macOS account username.
    ///   - password: macOS account password.
    ///   - privateKeyData: Optional fixed private key bytes for deterministic tests. When `nil`, cryptographically secure random bytes are generated via `SecRandomCopyBytes`.
    public static func appleDHResponse(
        generator: UInt16,
        keyLength: Int,
        prime: Data,
        serverPublicKey: Data,
        username: String,
        password: String,
        privateKeyData: Data? = nil
    ) throws -> AppleDHResult {
        guard keyLength > 0 else {
            throw RFBError.invalidData("Apple DH keyLength must be positive")
        }
        guard prime.count == keyLength else {
            throw RFBError.invalidData("Apple DH prime length \(prime.count) does not match keyLength \(keyLength)")
        }
        guard serverPublicKey.count == keyLength else {
            throw RFBError.invalidData("Apple DH serverPublicKey length \(serverPublicKey.count) does not match keyLength \(keyLength)")
        }

        let p = BigUInt(bigEndianData: prime)
        guard p > BigUInt(2) else {
            throw RFBError.invalidData("Apple DH prime must be > 2")
        }
        let g = BigUInt(UInt64(generator))
        let serverPub = BigUInt(bigEndianData: serverPublicKey)

        let privateKey: BigUInt
        if let fixed = privateKeyData {
            privateKey = BigUInt(bigEndianData: fixed)
        } else {
            // RFC 3526 §8 / NIST SP 800-56A: a 256-bit private exponent matches 4096-bit MODP security
            // while avoiding 16x redundant exponentiation work on macOS Screen Sharing's 512-byte DH primes.
            let exponentByteLength = min(keyLength, 32)
            var randomBytes = try secureRandomBytes(count: exponentByteLength)
            if exponentByteLength >= 16 {
                randomBytes[0] |= 0x80
            }
            let pMinusTwo = p - BigUInt(2)
            privateKey = (BigUInt(bigEndianData: randomBytes) % pMinusTwo) + BigUInt.one
        }

        let clientPubInt: BigUInt
        let sharedSecretInt: BigUInt
        if let mont = BigUInt.MontgomeryContext(modulus: p) {
            final class DHSlot: @unchecked Sendable {
                var value: BigUInt = .zero
            }
            let pubSlot = DHSlot()
            let secretSlot = DHSlot()
            // Compute g^a mod p and B^a mod p concurrently on 2 cores, sharing the Montgomery context.
            DispatchQueue.concurrentPerform(iterations: 2) { index in
                if index == 0 {
                    pubSlot.value = mont.modExp(base: g, exponent: privateKey)
                } else {
                    secretSlot.value = mont.modExp(base: serverPub, exponent: privateKey)
                }
            }
            clientPubInt = pubSlot.value
            sharedSecretInt = secretSlot.value
        } else {
            clientPubInt = g.modExp(exponent: privateKey, modulus: p)
            sharedSecretInt = serverPub.modExp(exponent: privateKey, modulus: p)
        }

        let clientPublicKey = clientPubInt.bigEndianData(paddedLength: keyLength)
        let sharedSecret = sharedSecretInt.bigEndianData(paddedLength: keyLength)
        let aesKey = Data(Insecure.MD5.hash(data: sharedSecret))

        let plaintext = encodeARDCredentialsBlock(username: username, password: password)
        let encryptedCredentials = try encryptECB(
            algorithm: CCAlgorithm(kCCAlgorithmAES),
            key: aesKey,
            plaintext: plaintext
        )

        return AppleDHResult(
            encryptedCredentials: encryptedCredentials,
            clientPublicKey: clientPublicKey,
            sharedSecret: sharedSecret,
            aesKey: aesKey
        )
    }

    // MARK: - CommonCrypto Helpers

    internal static func encryptECB(algorithm: CCAlgorithm, key: Data, plaintext: Data) throws -> Data {
        var outLength = 0
        var output = Data(count: plaintext.count)
        let status: CCCryptorStatus = output.withUnsafeMutableBytes { outBuf in
            plaintext.withUnsafeBytes { inBuf in
                key.withUnsafeBytes { keyBuf in
                    CCCrypt(
                        CCOperation(kCCEncrypt),
                        algorithm,
                        CCOptions(kCCOptionECBMode),
                        keyBuf.baseAddress,
                        key.count,
                        nil,
                        inBuf.baseAddress,
                        plaintext.count,
                        outBuf.baseAddress,
                        outBuf.count,
                        &outLength
                    )
                }
            }
        }
        guard status == kCCSuccess else {
            throw RFBError.cryptoError("CCCrypt failed with status \(status)")
        }
        output.count = outLength
        return output
    }

    internal static func decryptECB(algorithm: CCAlgorithm, key: Data, ciphertext: Data) throws -> Data {
        var outLength = 0
        var output = Data(count: ciphertext.count)
        let status: CCCryptorStatus = output.withUnsafeMutableBytes { outBuf in
            ciphertext.withUnsafeBytes { inBuf in
                key.withUnsafeBytes { keyBuf in
                    CCCrypt(
                        CCOperation(kCCDecrypt),
                        algorithm,
                        CCOptions(kCCOptionECBMode),
                        keyBuf.baseAddress,
                        key.count,
                        nil,
                        inBuf.baseAddress,
                        ciphertext.count,
                        outBuf.baseAddress,
                        outBuf.count,
                        &outLength
                    )
                }
            }
        }
        guard status == kCCSuccess else {
            throw RFBError.cryptoError("CCCrypt decrypt failed with status \(status)")
        }
        output.count = outLength
        return output
    }

    public static func secureRandomBytes(count: Int) throws -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        guard status == errSecSuccess else {
            throw RFBError.cryptoError("SecRandomCopyBytes failed with status \(status)")
        }
        return Data(bytes)
    }
}
