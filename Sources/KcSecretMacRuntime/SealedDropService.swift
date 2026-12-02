import CryptoKit
import Foundation
import KcSecretCrypto
import KcSecretProtocol

public struct SealedDropHTTPResponse: Equatable, Sendable {
    public let statusCode: Int
    public let contentType: String
    public let headers: [String: String]
    public let body: Data

    public init(
        statusCode: Int,
        contentType: String,
        headers: [String: String] = [:],
        body: Data
    ) {
        self.statusCode = statusCode
        self.contentType = contentType
        self.headers = headers
        self.body = body
    }

    public var bodyString: String {
        String(decoding: body, as: UTF8.self)
    }
}

/// Manages 1-time E2EE Sealed Drops conforming to `SealedDrop.tla`:
/// - `GET /drop/<id>` renders a preview-safe HTML confirmation page without burning ciphertext.
/// - `POST /drop/<id>/claim` checks origin (`Sec-Fetch-Site` == `same-origin` or nil) and claim proof hash,
///   then atomically consumes the entry in `O(1)` and wipes ciphertext from memory (`410 Gone` on replay/expiry).
public final class SealedDropService: @unchecked Sendable {
    private struct StoredLinkDrop {
        var descriptor: SealedDropDescriptor
        var ciphertext: Data
        var claimTokenHash: Data
    }

    private let lock = NSLock()
    private let nowWall: @Sendable () -> Date
    private var linkDrops: [UUID: StoredLinkDrop] = [:]

    public init(nowWall: @escaping @Sendable () -> Date = { Date() }) {
        self.nowWall = nowWall
    }

    public func createDrop(
        keyName: String,
        secretData: Data,
        mode: SealedDropMode,
        recipientPublicKeyBase64: String? = nil,
        recipientHint: String? = nil,
        ttlSeconds: Int = 300,
        baseURLString: String = "https://127.0.0.1",
        approvedBy: ApprovalAuthMethod,
        deviceName: String? = nil
    ) throws -> IPCSealedDropCreateResult {
        let createdAt = nowWall()
        let boundedTTL = max(10, min(ttlSeconds, 86_400))
        let expiresAt = createdAt.addingTimeInterval(TimeInterval(boundedTTL))
        let dropID = UUID()

        let descriptor = SealedDropDescriptor(
            dropID: dropID,
            mode: mode,
            keyName: keyName,
            recipientHint: recipientHint,
            createdAt: createdAt,
            expiresAt: expiresAt,
            status: .available
        )

        switch mode {
        case .knownPeerHPKE:
            guard let pubB64 = recipientPublicKeyBase64,
                  let pubData = Data(base64Encoded: pubB64) else {
                throw EnvelopeCryptoError.invalidPublicKey
            }
            let (encap, ct) = try SealedDropCrypto.sealForKnownPeer(
                plaintext: secretData,
                dropID: dropID,
                expiresAt: expiresAt,
                recipientPublicKeyData: pubData,
                recipientHint: recipientHint
            )
            return IPCSealedDropCreateResult(
                descriptor: descriptor,
                dropURL: nil,
                knownPeerEncapsulatedKeyBase64: encap.base64EncodedString(),
                knownPeerCiphertextBase64: ct.base64EncodedString(),
                approvedBy: approvedBy,
                deviceName: deviceName
            )

        case .externalHumanLink:
            var (dropKey, ciphertext, claimHash) = try SealedDropCrypto.sealForLink(
                plaintext: secretData,
                dropID: dropID,
                expiresAt: expiresAt,
                recipientHint: recipientHint
            )
            defer { MemoryZeroizer.zeroize(&dropKey) }

            lock.lock()
            linkDrops[dropID] = StoredLinkDrop(
                descriptor: descriptor,
                ciphertext: ciphertext,
                claimTokenHash: claimHash
            )
            lock.unlock()

            let fragment = SealedDropCrypto.base64URLEncode(dropKey)
            let cleanBase = baseURLString.hasSuffix("/") ? String(baseURLString.dropLast()) : baseURLString
            let fullURL = "\(cleanBase)/drop/\(dropID.uuidString.lowercased())#k=\(fragment)"
            return IPCSealedDropCreateResult(
                descriptor: descriptor,
                dropURL: fullURL,
                knownPeerEncapsulatedKeyBase64: nil,
                knownPeerCiphertextBase64: nil,
                approvedBy: approvedBy,
                deviceName: deviceName
            )
        }
    }

    public func status(of dropID: UUID) -> SealedDropStatus? {
        lock.lock()
        defer { lock.unlock() }
        guard let item = linkDrops[dropID] else { return nil }
        if item.descriptor.status == .consumed { return .consumed }
        if nowWall() >= item.descriptor.expiresAt { return .expired }
        return .available
    }

    /// Link preview bots hit `GET /drop/<id>`. Must NEVER consume or expose ciphertext.
    public func handleGetConfirmationPage(dropID: UUID) -> SealedDropHTTPResponse {
        lock.lock()
        guard let item = linkDrops[dropID] else {
            lock.unlock()
            return jsonResponse(statusCode: 404, body: #"{"error":"not_found"}"#)
        }
        let expired = nowWall() >= item.descriptor.expiresAt
        let consumed = item.descriptor.status == .consumed
        let hint = item.descriptor.recipientHint ?? "authorized recipient"
        lock.unlock()

        if consumed || expired {
            return htmlResponse(
                statusCode: 410,
                html: "<!doctype html><html><body><h2>Secret Drop Unavailable</h2><p>This one-time secret has already been claimed or expired.</p></body></html>"
            )
        }

        let safeID = dropID.uuidString.lowercased()
        let safeHint = Self.escapeHTML(hint)
        let html = """
        <!doctype html>
        <html>
        <head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow"><title>KCSecret One-Time Drop</title></head>
        <body>
        <h2>One-Time Encrypted Secret Drop</h2>
        <p>Recipient: \(safeHint)</p>
        <p>Click Reveal to claim and permanently erase the server copy. The decryption key stays in your URL fragment and is never sent to the server.</p>
        <button id="claimBtn">Reveal One-Time Secret</button>
        <pre id="out" style="margin-top:1rem;"></pre>
        <script>
        function b64urlToBytes(str) {
          let b64 = str.replace(/-/g, '+').replace(/_/g, '/');
          while (b64.length % 4 !== 0) b64 += '=';
          return Uint8Array.from(atob(b64), c => c.charCodeAt(0));
        }
        function b64ToBytes(str) {
          return Uint8Array.from(atob(str), c => c.charCodeAt(0));
        }
        document.getElementById('claimBtn').onclick = async () => {
          const m = /k=([A-Za-z0-9_-]+)/.exec(location.hash || '');
          if (!m) { document.getElementById('out').textContent = 'Missing fragment key'; return; }
          const keyBytes = b64urlToBytes(m[1]);
          const ikm = await crypto.subtle.importKey('raw', keyBytes, 'HKDF', false, ['deriveBits']);
          const bits = await crypto.subtle.deriveBits({
            name: 'HKDF', hash: 'SHA-256',
            salt: new TextEncoder().encode('\(safeID)'),
            info: new TextEncoder().encode('kc-secret-drop-claim-v1')
          }, ikm, 256);
          const tokenB64 = btoa(String.fromCharCode(...new Uint8Array(bits)));
          const res = await fetch('/drop/\(safeID)/claim', {
            method: 'POST',
            headers: {'Content-Type':'application/json'},
            body: JSON.stringify({claimTokenBase64: tokenB64})
          });
          if (!res.ok) { document.getElementById('out').textContent = 'Drop unavailable (' + res.status + ')'; return; }
          const payload = await res.json();
          const combined = b64ToBytes(payload.ciphertextBase64);
          const iv = combined.slice(0, 12);
          const cipherTag = combined.slice(12);
          const prefix = new TextEncoder().encode('kc-sealed-drop-v3|\(safeID)|');
          const epochBuf = new ArrayBuffer(8);
          new DataView(epochBuf).setBigInt64(0, BigInt(payload.expiresAtEpoch), false);
          const suffix = payload.recipientHint ? new TextEncoder().encode('|' + payload.recipientHint) : new Uint8Array(0);
          const aad = new Uint8Array(prefix.length + 8 + suffix.length);
          aad.set(prefix, 0);
          aad.set(new Uint8Array(epochBuf), prefix.length);
          aad.set(suffix, prefix.length + 8);
          const aesKey = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
          const plainBuf = await crypto.subtle.decrypt({name: 'AES-GCM', iv, additionalData: aad}, aesKey, cipherTag);
          document.getElementById('out').textContent = new TextDecoder().decode(plainBuf);
        };
        </script>
        </body>
        </html>
        """
        return htmlResponse(statusCode: 200, html: html)
    }

    public func handlePostClaim(
        dropID: UUID,
        claimTokenBase64: String,
        secFetchSite: String? = nil
    ) -> SealedDropHTTPResponse {
        if let secFetchSite,
           !secFetchSite.isEmpty,
           secFetchSite != "same-origin" && secFetchSite != "none" {
            return jsonResponse(statusCode: 403, body: #"{"error":"cross_site_rejected"}"#)
        }
        guard let claimToken = Data(base64Encoded: claimTokenBase64) else {
            return jsonResponse(statusCode: 400, body: #"{"error":"invalid_claim_token"}"#)
        }
        let presentedHash = SealedDropCrypto.hashClaimToken(claimToken)

        lock.lock()
        guard var item = linkDrops[dropID] else {
            lock.unlock()
            return jsonResponse(statusCode: 404, body: #"{"error":"not_found"}"#)
        }
        if item.descriptor.status == .consumed {
            lock.unlock()
            return jsonResponse(statusCode: 410, body: #"{"error":"already_consumed"}"#)
        }
        if nowWall() >= item.descriptor.expiresAt {
            item.descriptor = SealedDropDescriptor(
                dropID: item.descriptor.dropID,
                mode: item.descriptor.mode,
                keyName: item.descriptor.keyName,
                recipientHint: item.descriptor.recipientHint,
                createdAt: item.descriptor.createdAt,
                expiresAt: item.descriptor.expiresAt,
                status: .expired
            )
            MemoryZeroizer.zeroize(&item.ciphertext)
            linkDrops[dropID] = item
            lock.unlock()
            return jsonResponse(statusCode: 410, body: #"{"error":"expired"}"#)
        }
        guard Self.constantTimeEquals(presentedHash, item.claimTokenHash) else {
            lock.unlock()
            return jsonResponse(statusCode: 403, body: #"{"error":"claim_proof_mismatch"}"#)
        }

        // Atomic transition to consumed + immediate ciphertext zeroization before returning.
        let ciphertextCopy = item.ciphertext
        let expiresAtEpoch = Int64(floor(item.descriptor.expiresAt.timeIntervalSince1970))
        let expiresAtISO = ISO8601DateFormatter().string(from: item.descriptor.expiresAt)
        let hint = item.descriptor.recipientHint
        MemoryZeroizer.zeroize(&item.ciphertext)
        item.descriptor = SealedDropDescriptor(
            dropID: item.descriptor.dropID,
            mode: item.descriptor.mode,
            keyName: item.descriptor.keyName,
            recipientHint: item.descriptor.recipientHint,
            createdAt: item.descriptor.createdAt,
            expiresAt: item.descriptor.expiresAt,
            status: .consumed
        )
        linkDrops[dropID] = item
        lock.unlock()

        let responseDict: [String: Any] = [
            "dropID": dropID.uuidString.lowercased(),
            "ciphertextBase64": ciphertextCopy.base64EncodedString(),
            "expiresAt": expiresAtISO,
            "expiresAtEpoch": expiresAtEpoch,
            "recipientHint": hint ?? "",
        ]
        guard let jsonData = try? JSONSerialization.data(withJSONObject: responseDict, options: [.sortedKeys]) else {
            return jsonResponse(statusCode: 500, body: #"{"error":"serialization_failed"}"#)
        }
        return SealedDropHTTPResponse(
            statusCode: 200,
            contentType: "application/json; charset=utf-8",
            headers: ["Cache-Control": "no-store"],
            body: jsonData
        )
    }

    private static func constantTimeEquals(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count {
            diff |= a[i] ^ b[i]
        }
        return diff == 0
    }

    private static func escapeHTML(_ value: String) -> String {
        value
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
    }

    private func htmlResponse(statusCode: Int, html: String) -> SealedDropHTTPResponse {
        SealedDropHTTPResponse(
            statusCode: statusCode,
            contentType: "text/html; charset=utf-8",
            headers: ["Cache-Control": "no-store"],
            body: Data(html.utf8)
        )
    }

    private func jsonResponse(statusCode: Int, body: String) -> SealedDropHTTPResponse {
        SealedDropHTTPResponse(
            statusCode: statusCode,
            contentType: "application/json; charset=utf-8",
            headers: ["Cache-Control": "no-store"],
            body: Data(body.utf8)
        )
    }
}
