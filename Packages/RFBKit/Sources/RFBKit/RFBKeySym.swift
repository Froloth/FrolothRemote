import Foundation
#if canImport(UIKit)
import UIKit
#endif

/// X11 KeySym constants and USB HID / iPadOS keyboard translation (RFC 6143 §7.5.4).
public enum RFBKeySym: Sendable {
    // Control & Editing
    public static let backSpace: UInt32 = 0xFF08
    public static let tab: UInt32 = 0xFF09
    public static let returnKey: UInt32 = 0xFF0D
    public static let escape: UInt32 = 0xFF1B
    public static let insert: UInt32 = 0xFF63
    public static let delete: UInt32 = 0xFFFF

    // Cursor & Navigation
    public static let home: UInt32 = 0xFF50
    public static let left: UInt32 = 0xFF51
    public static let up: UInt32 = 0xFF52
    public static let right: UInt32 = 0xFF53
    public static let down: UInt32 = 0xFF54
    public static let pageUp: UInt32 = 0xFF55
    public static let pageDown: UInt32 = 0xFF56
    public static let end: UInt32 = 0xFF57

    // Function Keys
    public static let f1: UInt32 = 0xFFBE
    public static let f2: UInt32 = 0xFFBF
    public static let f3: UInt32 = 0xFFC0
    public static let f4: UInt32 = 0xFFC1
    public static let f5: UInt32 = 0xFFC2
    public static let f6: UInt32 = 0xFFC3
    public static let f7: UInt32 = 0xFFC4
    public static let f8: UInt32 = 0xFFC5
    public static let f9: UInt32 = 0xFFC6
    public static let f10: UInt32 = 0xFFC7
    public static let f11: UInt32 = 0xFFC8
    public static let f12: UInt32 = 0xFFC9

    // Modifiers (macOS screensharingd maps Super_L / Meta_L -> Command, Alt_L -> Option)
    public static let shiftLeft: UInt32 = 0xFFE1
    public static let shiftRight: UInt32 = 0xFFE2
    public static let controlLeft: UInt32 = 0xFFE3
    public static let controlRight: UInt32 = 0xFFE4
    public static let capsLock: UInt32 = 0xFFE5
    public static let metaLeft: UInt32 = 0xFFE7
    public static let metaRight: UInt32 = 0xFFE8
    public static let altLeft: UInt32 = 0xFFE9
    public static let altRight: UInt32 = 0xFFEA
    public static let superLeft: UInt32 = 0xFFEB
    public static let superRight: UInt32 = 0xFFEC

    /// Convenience alias for macOS Command key (`XK_Super_L`).
    public static let commandLeft: UInt32 = superLeft
    public static let commandRight: UInt32 = superRight
    public static let optionLeft: UInt32 = altLeft
    public static let optionRight: UInt32 = altRight

    /// USB HID Keyboard/Keypad usage page (`0x07`) raw codes — identical to `UIKeyboardHIDUsage.rawValue`.
    public enum HIDUsage: Int, Sendable {
        case keyboardReturnOrEnter = 0x28
        case keyboardEscape = 0x29
        case keyboardDeleteOrBackspace = 0x2A
        case keyboardTab = 0x2B
        case keyboardSpacebar = 0x2C
        case keyboardCapsLock = 0x39
        case keyboardF1 = 0x3A
        case keyboardF2 = 0x3B
        case keyboardF3 = 0x3C
        case keyboardF4 = 0x3D
        case keyboardF5 = 0x3E
        case keyboardF6 = 0x3F
        case keyboardF7 = 0x40
        case keyboardF8 = 0x41
        case keyboardF9 = 0x42
        case keyboardF10 = 0x43
        case keyboardF11 = 0x44
        case keyboardF12 = 0x45
        case keyboardInsert = 0x49
        case keyboardHome = 0x4A
        case keyboardPageUp = 0x4B
        case keyboardDeleteForward = 0x4C
        case keyboardEnd = 0x4D
        case keyboardPageDown = 0x4E
        case keyboardRightArrow = 0x4F
        case keyboardLeftArrow = 0x50
        case keyboardDownArrow = 0x51
        case keyboardUpArrow = 0x52
        case keypadEnter = 0x58
        case keyboardLeftControl = 0xE0
        case keyboardLeftShift = 0xE1
        case keyboardLeftAlt = 0xE2
        case keyboardLeftGUI = 0xE3
        case keyboardRightControl = 0xE4
        case keyboardRightShift = 0xE5
        case keyboardRightAlt = 0xE6
        case keyboardRightGUI = 0xE7
    }

    /// Converts a Unicode scalar into its X11 KeySym.
    public static func fromUnicodeScalar(_ scalar: Unicode.Scalar) -> UInt32? {
        let v = scalar.value
        switch v {
        case 0x08: return backSpace
        case 0x09: return tab
        case 0x0A, 0x0D: return returnKey
        case 0x1B: return escape
        case 0x7F: return delete
        case 0x0020...0x007E, 0x00A0...0x00FF:
            return v
        case 0x0100...0x10FFFF:
            return 0x0100_0000 | v
        default:
            return nil
        }
    }

    /// Maps a USB HID usage code (matching `UIKeyboardHIDUsage.rawValue`) and optional typed characters
    /// to an X11 KeySym suitable for RFB `KeyEvent`.
    public static func fromHIDUsage(_ usageCode: Int, characters: String? = nil) -> UInt32? {
        if let special = HIDUsage(rawValue: usageCode) {
            switch special {
            case .keyboardReturnOrEnter, .keypadEnter: return returnKey
            case .keyboardEscape: return escape
            case .keyboardDeleteOrBackspace: return backSpace
            case .keyboardTab: return tab
            case .keyboardSpacebar: return 0x0020
            case .keyboardCapsLock: return capsLock
            case .keyboardF1: return f1
            case .keyboardF2: return f2
            case .keyboardF3: return f3
            case .keyboardF4: return f4
            case .keyboardF5: return f5
            case .keyboardF6: return f6
            case .keyboardF7: return f7
            case .keyboardF8: return f8
            case .keyboardF9: return f9
            case .keyboardF10: return f10
            case .keyboardF11: return f11
            case .keyboardF12: return f12
            case .keyboardInsert: return insert
            case .keyboardHome: return home
            case .keyboardPageUp: return pageUp
            case .keyboardDeleteForward: return delete
            case .keyboardEnd: return end
            case .keyboardPageDown: return pageDown
            case .keyboardRightArrow: return right
            case .keyboardLeftArrow: return left
            case .keyboardDownArrow: return down
            case .keyboardUpArrow: return up
            case .keyboardLeftControl: return controlLeft
            case .keyboardLeftShift: return shiftLeft
            case .keyboardLeftAlt: return optionLeft
            case .keyboardLeftGUI: return commandLeft
            case .keyboardRightControl: return controlRight
            case .keyboardRightShift: return shiftRight
            case .keyboardRightAlt: return optionRight
            case .keyboardRightGUI: return commandRight
            }
        }

        if let characters, let scalar = characters.unicodeScalars.first {
            if let mapped = fromUnicodeScalar(scalar) {
                return mapped
            }
        }

        // Fallback for unmodified ASCII HID letter keys (0x04 'a' ... 0x1D 'z') when Control/Command suppresses characters.
        if usageCode >= 0x04 && usageCode <= 0x1D {
            return UInt32(0x61 + (usageCode - 0x04))
        }
        // Fallback for top-row digits (0x1E '1' ... 0x26 '9', 0x27 '0').
        if usageCode >= 0x1E && usageCode <= 0x26 {
            return UInt32(0x31 + (usageCode - 0x1E))
        }
        if usageCode == 0x27 {
            return 0x30
        }

        return nil
    }

    #if canImport(UIKit)
    /// Convenience overload for iPadOS `UIKey` / `UIKeyboardHIDUsage`.
    public static func fromUIKey(usage: UIKeyboardHIDUsage, characters: String?, charactersIgnoringModifiers: String? = nil) -> UInt32? {
        if let sym = fromHIDUsage(usage.rawValue, characters: characters) {
            return sym
        }
        if let fallback = charactersIgnoringModifiers, let scalar = fallback.unicodeScalars.first {
            return fromUnicodeScalar(scalar)
        }
        return nil
    }
    #endif
}
