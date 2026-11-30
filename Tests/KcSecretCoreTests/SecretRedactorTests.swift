import Foundation
import KcSecretCore
import Testing

@Suite("SecretRedactor and SecretPolicy")
struct SecretRedactorTests {
    @Test("Redacts exact and multiple overlapping secrets longest-first")
    func redactsLongestFirst() {
        let shortSecret = "tok_1234"
        let longSecret = "tok_1234_extended_9999"
        let redactor = SecretRedactor(secrets: [shortSecret, longSecret])

        let input = "header=\(longSecret) fallback=\(shortSecret) ok=plain"
        let output = redactor.redact(input)

        #expect(output == "header=[REDACTED] fallback=[REDACTED] ok=plain")
        #expect(!output.contains(shortSecret))
        #expect(!output.contains(longSecret))
    }

    @Test("StreamRedactor redacts secrets split across arbitrary chunk boundaries")
    func streamRedactorHandlesChunkSplits() {
        let secret = "DUMMY_SECRET_TOKEN_987654321"
        let fullText = "prefix-\(secret)-middle-\(secret)-suffix"
        let fullBytes = Array(fullText.utf8)

        for chunkSize in [1, 2, 3, 5, 7, 13, 64] {
            let stream = StreamRedactor(secrets: [secret])
            var collected = Data()
            var offset = 0
            while offset < fullBytes.count {
                let end = min(offset + chunkSize, fullBytes.count)
                let chunk = Data(fullBytes[offset..<end])
                collected.append(stream.process(chunk))
                offset = end
            }
            collected.append(stream.finish())

            let rendered = String(decoding: collected, as: UTF8.self)
            #expect(rendered == "prefix-[REDACTED]-middle-[REDACTED]-suffix")
            #expect(!rendered.contains(secret))
        }
    }

    @Test("Redactor preserves surrounding binary bytes without crashing")
    func handlesBinaryData() {
        let secret = "BIN_SECRET_XYZ"
        let redactor = SecretRedactor(secrets: [secret])
        var payload = Data([0x00, 0xFF, 0xFE])
        payload.append(Data(secret.utf8))
        payload.append(Data([0x80, 0x01]))

        let output = redactor.redact(payload)
        var expected = Data([0x00, 0xFF, 0xFE])
        expected.append(Data("[REDACTED]".utf8))
        expected.append(Data([0x80, 0x01]))
        #expect(output == expected)
    }

    @Test("SecretPolicy round-trips metadata comment and evaluates expiry")
    func policyRoundTrip() {
        let expires = Date(timeIntervalSince1970: 1_800_000_000)
        let policy = SecretPolicy(expiresAt: expires, oneTime: true)

        let encoded = policy.encodeMetadataComment()
        #expect(encoded != nil)

        let decoded = SecretPolicy.decodeMetadataComment(encoded)
        #expect(decoded == policy)
        #expect(!decoded.isExpired(asOf: Date(timeIntervalSince1970: 1_799_999_999)))
        #expect(decoded.isExpired(asOf: Date(timeIntervalSince1970: 1_800_000_000)))
        #expect(SecretPolicy.decodeMetadataComment(nil) == .persistent)
        #expect(SecretPolicy.decodeMetadataComment("not-json") == .persistent)
    }
}
