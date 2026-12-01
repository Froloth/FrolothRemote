#if canImport(AppKit)
import AppKit
#endif

public protocol ClipboardProvider {
    func readString() -> String?
    func clear()
}

#if os(macOS)
public struct PasteboardClipboard: ClipboardProvider {
    public init() {}

    public func readString() -> String? {
        NSPasteboard.general.string(forType: .string)
    }

    public func clear() {
        NSPasteboard.general.clearContents()
    }
}
#endif
