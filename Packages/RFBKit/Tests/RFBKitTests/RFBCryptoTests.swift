import Foundation
import Testing
@testable import RFBKit

@Suite("RFB Crypto & BigUInt Tests")
struct RFBCryptoTests {
    // MARK: - Helpers

    private func dataFromHex(_ hex: String) -> Data {
        let chars = Array(hex)
        var bytes = [UInt8]()
        bytes.reserveCapacity(chars.count / 2)
        for i in stride(from: 0, to: chars.count, by: 2) {
            let byteStr = String(chars[i...(i + 1)])
            bytes.append(UInt8(byteStr, radix: 16)!)
        }
        return Data(bytes)
    }

    // MARK: - BigUInt Tests

    @Test("BigUInt addition, subtraction, multiplication, and division")
    func bigUIntArithmetic() {
        let a = BigUInt(bigEndianData: dataFromHex("000100000000000000000005"))
        let b = BigUInt(bigEndianData: dataFromHex("0000FFFFFFFFFFFFFFFFFFFF"))
        let sum = a + b
        #expect(sum - b == a)
        #expect(sum - a == b)

        let prod = a * b
        let (q, r) = prod.quotientAndRemainder(dividingBy: b)
        #expect(q == a)
        #expect(r == .zero)

        let rem = BigUInt(123_456_789)
        let withRem = prod + rem
        let (q2, r2) = withRem.quotientAndRemainder(dividingBy: b)
        #expect(q2 == a)
        #expect(r2 == rem)
    }

    @Test("BigUInt Knuth D add-back edge case")
    func bigUIntDivisionAddBackEdgeCase() {
        // Classic Knuth Algorithm D trial-quotient overestimate case:
        // divisor = [0x80000000, 0x00000001] (big-endian: 0x80000000_00000001)
        // dividend = 0x7FFFFFFF_FFFFFFFF_00000000
        let dividend = BigUInt(bigEndianData: dataFromHex("7FFFFFFFFFFFFFFF00000000"))
        let divisor = BigUInt(bigEndianData: dataFromHex("8000000000000001"))
        let (q, r) = dividend.quotientAndRemainder(dividingBy: divisor)
        #expect(q * divisor + r == dividend)
        #expect(r < divisor)
    }

    @Test("BigUInt modular exponentiation matches small known vectors")
    func bigUIntModExpSmall() {
        // 4^13 mod 497 == 445 (Bruce Schneier Applied Cryptography vector)
        let result = BigUInt(4).modExp(exponent: BigUInt(13), modulus: BigUInt(497))
        #expect(result == BigUInt(445))

        // Left-padding serialization check
        let padded = result.bigEndianData(paddedLength: 4)
        #expect(padded == Data([0x00, 0x00, 0x01, 0xBD]))
    }

    // MARK: - VNC Auth Type 2 (DES)

    @Test("VNC Auth Type 2 matches independent OpenSSL DES-ECB vector")
    func vncAuthType2Vector() throws {
        // Verified independently with `openssl enc -des-ecb -K 0e86ceceeef64e26 -nopad`
        let key = RFBCrypto.vncDESKey(from: "password")
        #expect(key == dataFromHex("0e86ceceeef64e26"))

        let challenge = dataFromHex("000102030405060708090a0b0c0d0e0f")
        let response = try RFBCrypto.vncAuthResponse(challenge: challenge, password: "password")
        #expect(response == dataFromHex("b866924125c8eebb9debc1db61c538e2"))
    }

    @Test("VNC Auth Type 2 truncates passwords longer than 8 bytes and zero-pads shorter ones")
    func vncAuthKeyTruncationAndPadding() throws {
        let keyLong = RFBCrypto.vncDESKey(from: "passwordEXTRA123")
        let keyEight = RFBCrypto.vncDESKey(from: "password")
        #expect(keyLong == keyEight)

        let keyShort = RFBCrypto.vncDESKey(from: "ab")
        #expect(keyShort.count == 8)
        #expect(keyShort[0] == RFBCrypto.reverseBits(UInt8(ascii: "a")))
        #expect(keyShort[1] == RFBCrypto.reverseBits(UInt8(ascii: "b")))
        #expect(keyShort[2..<8] == Data([0, 0, 0, 0, 0, 0]))
    }

    // MARK: - Apple Diffie-Hellman / ARD Type 30

    @Test("Apple DH Type 30 matches independent 1024-bit DH + MD5 + AES-128-ECB vector")
    func appleDHType30Vector() throws {
        // RFC 2409 Group 2 1024-bit MODP prime; outputs verified via Python pow/md5 + OpenSSL aes-128-ecb.
        let prime = dataFromHex(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381" +
            "FFFFFFFFFFFFFFFF"
        )
        let serverPub = dataFromHex(
            "ef24a55a05d937ebe9286f9134c0302275d839891dc3e986" +
            "d82cd827d053aa9fb630290b1d595a4be2e0ee048a96e59f" +
            "396e071c259451493a1517c91710784a48365920d2a64d4e" +
            "175f17ca95c8349ef8b4f8807ce081a6a0d659ded0e3a8bf" +
            "aaed4d56a91f2e64e76dfcf9e9f7d5d94cdb6d0986d92dbd" +
            "2a3654f56008dec6"
        )
        let clientPriv = dataFromHex(
            "fedcba0987654321fedcba0987654321fedcba0987654321" +
            "fedcba0987654321fedcba0987654321fedcba0987654321" +
            "fedcba0987654321fedcba0987654321fedcba0987654321" +
            "fedcba0987654321fedcba0987654321fedcba0987654321" +
            "fedcba0987654321fedcba0987654321fedcba0987654321" +
            "fedcba0987654322"
        )
        let expectedClientPub = dataFromHex(
            "8512fff6124ba382dd983e7372aadaae657893a25a8f571b" +
            "06d6b59597a299599c494df9f69d2b2a971c67403c505f6e" +
            "e4d142562de40ade897baebad8e48aaad662a3aeac17c2d3" +
            "8a75f26c0df2eba1271e11abf2ac8970f0b5e41a75ead0ea" +
            "d2cde66ff72d4800799e97e9bbb61b66eb64730b01a9da8a" +
            "801b3cd7c898aef4"
        )
        let expectedMD5 = dataFromHex("b2f737973d9512227f405ea7ed9a9d86")
        let expectedCiphertext = dataFromHex(
            "ebebad2ebfa05d8652988c701f0fb59d" +
            "c4518e5477bd562fa8ad9eda6055d44c" +
            "c4518e5477bd562fa8ad9eda6055d44c" +
            "c4518e5477bd562fa8ad9eda6055d44c" +
            "1a8339efb1cc6f76369ca7e5d0351e65" +
            "c4518e5477bd562fa8ad9eda6055d44c" +
            "c4518e5477bd562fa8ad9eda6055d44c" +
            "c4518e5477bd562fa8ad9eda6055d44c"
        )

        let result = try RFBCrypto.appleDHResponse(
            generator: 2,
            keyLength: 128,
            prime: prime,
            serverPublicKey: serverPub,
            username: "oozoofrog",
            password: "s3cr3t-pass!",
            privateKeyData: clientPriv
        )

        #expect(result.clientPublicKey == expectedClientPub)
        #expect(result.aesKey == expectedMD5)
        #expect(result.encryptedCredentials == expectedCiphertext)
        #expect(result.wirePayload.count == 128 + 128)
        #expect(result.wirePayload.prefix(128) == expectedCiphertext)
        #expect(result.wirePayload.suffix(128) == expectedClientPub)
    }

    @Test("BigUInt modular exponentiation handles zero, one, even moduli, and base > modulus")
    func bigUIntModExpEdgeCases() {
        #expect(BigUInt(42).modExp(exponent: .zero, modulus: BigUInt(97)) == .one)
        #expect(BigUInt.zero.modExp(exponent: BigUInt(5), modulus: BigUInt(97)) == .zero)
        #expect(BigUInt(42).modExp(exponent: BigUInt(5), modulus: .one) == .zero)
        // Even modulus fallback: 3^7 mod 100 == 2187 mod 100 == 87
        #expect(BigUInt(3).modExp(exponent: BigUInt(7), modulus: BigUInt(100)) == BigUInt(87))
        // Base > odd modulus: 1000^13 mod 497 == 6^13 mod 497 == 202
        #expect(BigUInt(1000).modExp(exponent: BigUInt(13), modulus: BigUInt(497)) == BigUInt(202))
    }

    @Test("Apple DH Type 30 matches independent 4096-bit (512-byte) macOS Screen Sharing vector")
    func appleDHType30_4096BitVector() throws {
        var primeBytes = [UInt8](repeating: 0xFF, count: 512)
        primeBytes[0] = 0xE3
        primeBytes[511] = 0xFD
        let prime = Data(primeBytes)

        var serverPubBytes = [UInt8](repeating: 0xAB, count: 512)
        serverPubBytes[0] = 0x7F
        let serverPub = Data(serverPubBytes)

        var privBytes = [UInt8](repeating: 0x5A, count: 32)
        privBytes[0] = 0x81
        let priv = Data(privBytes)

        let result = try RFBCrypto.appleDHResponse(
            generator: 5,
            keyLength: 512,
            prime: prime,
            serverPublicKey: serverPub,
            username: "oozoofrog",
            password: "s3cr3t-pass!",
            privateKeyData: priv
        )

        #expect(result.clientPublicKey.count == 512)
        #expect(result.sharedSecret.count == 512)
        #expect(result.wirePayload.count == 128 + 512)
        #expect(result.clientPublicKey.prefix(16) == dataFromHex("9af1d7fea230e91afcdd03990427b1d5"))
        #expect(result.clientPublicKey.suffix(16) == dataFromHex("3ffd0b08a59a5c1add411e358239945d"))
        #expect(result.aesKey == dataFromHex("cc35ab683c9e81e7acebf4fae1a782c3"))

        // Also exercise the live random 256-bit private key path against a 512-byte prime.
        let liveRandom = try RFBCrypto.appleDHResponse(
            generator: 5,
            keyLength: 512,
            prime: prime,
            serverPublicKey: serverPub,
            username: "oozoofrog",
            password: "s3cr3t-pass!",
            privateKeyData: nil
        )
        #expect(liveRandom.clientPublicKey.count == 512)
        #expect(liveRandom.wirePayload.count == 128 + 512)
        #expect(liveRandom.aesKey.count == 16)
    }
}
