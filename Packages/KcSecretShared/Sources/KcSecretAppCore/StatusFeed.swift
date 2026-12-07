import Foundation
import Observation

public enum StatusKind: Equatable, Sendable {
    case info
    case success
    case error
}

public struct StatusMessage: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let kind: StatusKind
    public let text: String
}

@MainActor @Observable
public final class StatusFeed {
    public private(set) var current: StatusMessage?

    public init() {}

    public func post(_ kind: StatusKind, _ text: String) {
        let safeText = Self.redact(text)
        current = StatusMessage(id: UUID(), kind: kind, text: safeText)
    }

    public func dismiss() {
        current = nil
    }

    static func redact(_ text: String) -> String {
        guard let fragment = text.range(of: "#k=", options: .caseInsensitive) else { return text }
        return String(text[..<fragment.lowerBound]) + "[공유 키 숨김]"
    }
}
