import CryptoKit
import Foundation

/// Parsed form of the manual QR peer field: `Base64` or `DeviceUUID:Base64` of a P-256 X9.63 public key.
struct ParsedManualPeerKey: Equatable {
    let deviceID: UUID
    let publicKeyX963: Data
}

enum ManualPeerKeyError: LocalizedError, Equatable {
    case empty
    case invalidBase64
    case invalidP256Key

    var errorDescription: String? {
        switch self {
        case .empty: "상대 기기의 공개키를 입력하세요."
        case .invalidBase64: "Base64 형식의 공개키를 입력하세요."
        case .invalidP256Key: "유효한 P-256(X9.63) 공개키가 아닙니다."
        }
    }
}

enum ManualPeerKeyInput {
    static func parse(_ raw: String) throws -> ParsedManualPeerKey {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw ManualPeerKeyError.empty }

        let parts = trimmed.split(separator: ":", maxSplits: 1).map(String.init)
        let deviceID: UUID
        let base64: String
        if parts.count == 2, let uuid = UUID(uuidString: parts[0]) {
            deviceID = uuid
            base64 = parts[1]
        } else {
            deviceID = UUID()
            base64 = trimmed
        }
        guard let data = Data(base64Encoded: base64) else { throw ManualPeerKeyError.invalidBase64 }
        guard (try? P256.Signing.PublicKey(x963Representation: data)) != nil else {
            throw ManualPeerKeyError.invalidP256Key
        }
        return ParsedManualPeerKey(deviceID: deviceID, publicKeyX963: data)
    }
}

/// Descriptors do not carry a device class, so the class shown in lists is inferred from the device name.
enum PairedDeviceDisplay {
    static func systemImage(forDeviceName name: String) -> String {
        let lower = name.lowercased()
        if lower.contains("watch") { return "applewatch" }
        if lower.contains("ipad") { return "ipad" }
        if lower.contains("mac") { return "laptopcomputer" }
        return "iphone"
    }

    static func classLabel(forDeviceName name: String) -> String {
        let lower = name.lowercased()
        if lower.contains("watch") { return "Apple Watch" }
        if lower.contains("ipad") { return "iPad" }
        if lower.contains("mac") { return "Mac" }
        return "iPhone"
    }
}

/// A manual peer waiting for the user to compare the 6-digit code. Nothing is stored until it is confirmed.
struct PendingManualPeer: Equatable {
    let deviceID: UUID
    let deviceName: String
    let publicKeyX963: Data
    let formattedSASCode: String
    let hostDisplayName: String

    var classLabel: String { PairedDeviceDisplay.classLabel(forDeviceName: deviceName) }
}
