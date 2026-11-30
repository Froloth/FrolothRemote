import Foundation

public enum KeyNameValidator {
    /// Validates that a key name matches `^[A-Za-z_][A-Za-z0-9_]*$`.
    public static func isValid(_ name: String) -> Bool {
        var iterator = name.unicodeScalars.makeIterator()
        guard let first = iterator.next(), isASCIIAlphaOrUnderscore(first) else {
            return false
        }
        while let scalar = iterator.next() {
            if !isASCIIAlphanumericOrUnderscore(scalar) {
                return false
            }
        }
        return true
    }

    private static func isASCIIAlphaOrUnderscore(_ scalar: UnicodeScalar) -> Bool {
        switch scalar.value {
        case 0x41...0x5A, // A-Z
             0x61...0x7A, // a-z
             0x5F:        // _
            return true
        default:
            return false
        }
    }

    private static func isASCIIAlphanumericOrUnderscore(_ scalar: UnicodeScalar) -> Bool {
        switch scalar.value {
        case 0x30...0x39: // 0-9
            return true
        default:
            return isASCIIAlphaOrUnderscore(scalar)
        }
    }
}

/// Masks a secret for safe display.
/// Returns `"***"` if the secret has 10 or fewer characters,
/// otherwise returns `"\(prefix(4))...\(suffix(4))"`.
public func maskSecret(_ secret: String) -> String {
    if secret.count <= 10 {
        return "***"
    }
    return "\(secret.prefix(4))...\(secret.suffix(4))"
}
