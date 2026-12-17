#if os(macOS)
import Foundation
import KcSecretProtocol

/// A Cydeck peer can obtain and spend only a one-shot view-sharing lease.
enum CydeckLiveScope {
    static let signingIdentifier = "com.oozoofrog.cydeck"
    static let subject = "cydeck-live"
    private static let operation = "share_view"

    static func permits(_ request: IPCRequestEnvelope) -> Bool {
        switch request.method {
        case .authorizeAction:
            guard let action = request.authorizeAction else { return false }
            return action.kind == .agentTool && action.subject == subject && action.operation == operation
                && action.requestedMaxUses == 1 && (1...120).contains(action.requestedTTLSeconds)
                && action.risk == "strict" && action.allowRemoteUnlock && action.preferRemoteUnlock
                && action.requiredApproverDeviceID == nil && action.confirmationSalt == nil
                && action.confirmationCommitment == nil && action.onBehalfOf == "Cydeck"
                && validDigest(action.parametersDigest) && validSummary(action.summary)
        case .consumeAction:
            guard let action = request.consumeAction, let digest = action.parametersDigest else { return false }
            return action.kind == .agentTool && action.subject == subject
                && action.operation == operation && validDigest(digest)
        default:
            return false
        }
    }

    private static func validDigest(_ digest: String) -> Bool {
        digest.utf8.count == 64 && digest.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    private static func validSummary(_ summary: String) -> Bool {
        guard summary.utf8.count <= 640 else { return false }
        let pieces = summary.components(separatedBy: " · ")
        let prefix = "확인 번호 "
        guard pieces.count == 5, pieces[0] == "Cydeck", pieces[3] == "15분 화면 조작", pieces[4].hasPrefix(prefix) else {
            return false
        }
        for label in pieces[1...2] {
            guard (1...64).contains(label.count), !label.contains("·"),
                  !label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  label.rangeOfCharacter(from: CharacterSet.controlCharacters.union(.newlines)) == nil else { return false }
        }
        let number = pieces[4].dropFirst(prefix.count)
        return number.utf8.count == 6 && number.utf8.allSatisfy { (48...57).contains($0) }
    }
}
#endif
