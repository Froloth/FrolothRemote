#if os(macOS)
import AppKit
#endif
import Foundation

public enum SecurePromptError: Error, Equatable, CustomStringConvertible {
    case cancelled
    case unavailable(String)

    public var description: String {
        switch self {
        case .cancelled:
            return "Secret entry was cancelled by the user."
        case let .unavailable(reason):
            return "Native secure prompt is unavailable: \(reason)"
        }
    }
}

public protocol SecurePromptProvider {
    func promptSecret(keyName: String, reason: String?) throws -> String
}

#if os(macOS)
/// Native macOS secure input dialog using `NSAlert` + `NSSecureTextField`.
/// Allows the human owner to type a secret without exposing it to stdin, stdout,
/// shell history, or an agent context.
public struct NativeSecurePromptProvider: SecurePromptProvider, Sendable {
    public init() {}

    public func promptSecret(keyName: String, reason: String?) throws -> String {
        if Thread.isMainThread {
            return try MainActor.assumeIsolated {
                try Self.runModalPrompt(keyName: keyName, reason: reason)
            }
        }
        return try DispatchQueue.main.sync {
            try MainActor.assumeIsolated {
                try Self.runModalPrompt(keyName: keyName, reason: reason)
            }
        }
    }

    @MainActor
    private static func runModalPrompt(keyName: String, reason: String?) throws -> String {
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        app.activate(ignoringOtherApps: true)

        let alert = NSAlert()
        alert.alertStyle = .informational
        alert.messageText = "kc-secret: Enter secret for \(keyName)"
        if let reason, !reason.isEmpty {
            alert.informativeText = "\(reason)\n\nThe value is stored directly in your macOS Keychain and is never shown to agents."
        } else {
            alert.informativeText = "The value is stored directly in your macOS Keychain and is never shown to agents."
        }
        alert.addButton(withTitle: "Save to Keychain")
        alert.addButton(withTitle: "Cancel")

        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 340, height: 24))
        field.placeholderString = "Paste or type secret"
        alert.accessoryView = field
        alert.window.initialFirstResponder = field

        let response = alert.runModal()
        guard response == .alertFirstButtonReturn else {
            field.stringValue = ""
            throw SecurePromptError.cancelled
        }

        let value = StandardSecretInputProvider.trimTrailingNewlines(field.stringValue)
        field.stringValue = ""
        return value
    }
}
#endif
