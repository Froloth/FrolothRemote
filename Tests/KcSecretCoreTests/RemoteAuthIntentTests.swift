import Foundation
import KcSecretProtocol
import Testing

@Suite("Single-use remote approval intents")
struct RemoteAuthIntentTests {
    private static let hash = String(repeating: "ab", count: 32)

    private func intent(_ method: String = "pair_qr", service: String = "서재 Mac", action: String = "iPhone 연결",
                        hash: String = Self.hash, code: String? = "003281", ttl: Int = 90) throws -> RemoteAuthIntent {
        try RemoteAuthIntent(method: method, service: service, action: action,
                             challengeSHA256: hash, comparisonCode: code, ttlSeconds: ttl)
    }

    @Test func canonicalDigestAndOneTimeLeaseMatch() throws {
        let value = try intent()
        let payload = value.authorization
        #expect(payload.parametersDigest == "2dff74999b87ad0136015dc7ef679b53b1631774a0f7b2c2d04641039acb9997")
        #expect(payload.summary.contains("확인 번호 003281"))
        #expect(payload.subject == RemoteAuthIntent.subject && payload.operation == "pair_qr")
        #expect(payload.kind == .agentTool && payload.risk == "strict")
        #expect(payload.requestedMaxUses == 1 && payload.requestedTTLSeconds == 90)
        #expect(payload.preferRemoteUnlock && payload.allowRemoteUnlock)
        let id = UUID()
        let consume = value.consumption(leaseID: id)
        #expect(consume.leaseId == id)
        #expect(consume.subject == payload.subject && consume.operation == payload.operation)
        #expect(consume.parametersDigest == payload.parametersDigest)
        for envelope in [IPCRequestEnvelope(method: .authorizeAction, authorizeAction: payload),
                         IPCRequestEnvelope(method: .consumeAction, consumeAction: consume)] {
            let wire = try JSONEncoder().encode(envelope)
            let decoded = try JSONDecoder().decode(IPCRequestEnvelope.self, from: wire)
            #expect(RemoteAuthIntent.permits(decoded))
        }
    }

    @Test func eachFieldAffectsTheDigest() throws {
        let values = try [
            intent(), intent("sign_in"), intent("confirm"), intent("custom"),
            intent(service: "서재 PC"), intent(action: "iPad 연결"),
            intent(hash: String(repeating: "cd", count: 32)), intent(code: "003282"), intent(ttl: 1),
        ]
        let digests = Set(values.map { $0.authorization.parametersDigest })
        #expect(digests.count == values.count)
        for value in values {
            #expect(RemoteAuthIntent.permits(.init(method: .authorizeAction, authorizeAction: value.authorization)))
        }
        for method in ["sign_in", "confirm", "custom"] {
            let value = try RemoteAuthIntent(method: method, service: "com.example.product-1", action: "로그인_확인",
                                             challengeSHA256: Self.hash)
            #expect(value.ttlSeconds == 120 && value.comparisonCode == nil)
            #expect(RemoteAuthIntent.permits(.init(method: .authorizeAction, authorizeAction: value.authorization)))
        }
    }

    @Test func malformedAndPotentiallySensitiveInputsFailClosed() {
        typealias Failure = RemoteAuthIntent.ValidationError
        #expect(throws: Failure.invalidMethod) { _ = try intent("unknown") }
        #expect(throws: Failure.invalidComparisonCode) { _ = try intent(code: nil) }
        for code in ["", "12345", "1234567", "12345 ", "１２３４５６", "0012a4"] {
            #expect(throws: Failure.invalidComparisonCode) { _ = try intent("custom", code: code) }
        }
        for ttl in [-1, 0, 121, Int.max] {
            #expect(throws: Failure.invalidTTL) { _ = try intent(ttl: ttl) }
        }
        for hash in [Self.hash.uppercased(), Self.hash + "a", String(Self.hash.dropLast()),
                     String(repeating: "z", count: 64)] {
            #expect(throws: Failure.invalidChallenge) { _ = try intent(hash: hash) }
        }
        for label in ["", " ", " ... ", "...", "-_", " Leading", "Trailing ", "two  words", "x\nspoof",
                      "x\u{202E}abc", "x\u{200B}abc", "a · b", "a|b", "https://example.com", "user@host",
                      "data:abc", "key=secret", String(repeating: "a1", count: 16), Self.hash] {
            #expect(throws: Failure.invalidService) { _ = try intent(service: label) }
            #expect(throws: Failure.invalidAction) { _ = try intent(action: label) }
        }
        #expect(throws: Failure.invalidService) { _ = try intent(service: String(repeating: "집", count: 41)) }
        #expect(throws: Failure.invalidAction) { _ = try intent(action: String(repeating: "가", count: 65)) }
    }

    @Test func changingVisibleTextOrWeakeningPolicyIsRejected() throws {
        let payload = try intent().authorization
        let encoded = try JSONEncoder().encode(payload)
        let original = try #require(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        let changes: [String: Any] = [
            "subject": "other", "kind": "mac_ui_app", "operation": "custom", "onBehalfOf": "Admin",
            "requestedTTLSeconds": 91, "risk": "standard", "requestedMaxUses": 2,
            "allowRemoteUnlock": false, "preferRemoteUnlock": false, "parametersDigest": Self.hash,
            "requiredApproverDeviceID": UUID().uuidString, "confirmationSalt": Self.hash,
            "confirmationCommitment": Self.hash,
            "summary": payload.summary.replacingOccurrences(of: "003281", with: "003282"),
        ]
        for (field, value) in changes {
            var modified = original
            modified[field] = value
            let wire = try JSONSerialization.data(withJSONObject: modified)
            let changed = try JSONDecoder().decode(IPCAuthorizeActionRequest.self, from: wire)
            #expect(!RemoteAuthIntent.permits(.init(method: .authorizeAction, authorizeAction: changed)),
                    "Changed field \(field) was accepted")
        }
    }

    @Test func malformedSpendAndAmbiguousEnvelopesAreRejected() throws {
        let value = try intent()
        let spend = value.consumption(leaseID: UUID())
        let revoke = IPCRevokeAllLeasesRequest()
        let malformed: [IPCRequestEnvelope] = [
            .init(method: .authorizeAction),
            .init(method: .consumeAction),
            .init(method: .authorizeAction, authorizeAction: value.authorization, consumeAction: spend),
            .init(method: .consumeAction, authorizeAction: value.authorization, consumeAction: spend),
            .init(method: .consumeAction, consumeAction: spend, revokeAllLeases: revoke),
            .init(method: .revokeAllLeases, revokeAllLeases: revoke),
        ]
        for envelope in malformed {
            let permitted = RemoteAuthIntent.permits(envelope)
            #expect(permitted == false)
        }
        for (subject, op, digest) in [("other", "pair_qr", spend.parametersDigest),
                                      ("remote-auth", "unknown", spend.parametersDigest),
                                      ("remote-auth", "pair_qr", nil), ("remote-auth", "pair_qr", "abc")] {
            let invalid = IPCConsumeActionRequest(leaseId: spend.leaseId, kind: .agentTool, subject: subject,
                                                  operation: op, parametersDigest: digest)
            #expect(!RemoteAuthIntent.permits(.init(method: .consumeAction, consumeAction: invalid)))
        }
    }
}
