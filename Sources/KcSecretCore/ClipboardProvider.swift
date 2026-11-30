import AppKit

public protocol ClipboardProvider {
    func readString() -> String?
    func clear()
}

public struct PasteboardClipboard: ClipboardProvider {
    public init() {}

    public func readString() -> String? {
        NSPasteboard.general.string(forType: .string)
    }

    public func clear() {
        NSPasteboard.general.clearContents()
    }
}
