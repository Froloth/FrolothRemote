import KcSecretCore
import Testing

@Suite("Validation and Masking")
struct ValidationTests {
    @Test("Valid key names match ^[A-Za-z_][A-Za-z0-9_]*$")
    func validKeyNames() {
        #expect(KeyNameValidator.isValid("GEMINI_API_KEY"))
        #expect(KeyNameValidator.isValid("_PRIVATE_KEY"))
        #expect(KeyNameValidator.isValid("a"))
        #expect(KeyNameValidator.isValid("A1_b2_C3"))
        #expect(KeyNameValidator.isValid("_"))
    }

    @Test("Invalid key names are rejected")
    func invalidKeyNames() {
        #expect(!KeyNameValidator.isValid(""))
        #expect(!KeyNameValidator.isValid("1KEY"))
        #expect(!KeyNameValidator.isValid("MY-KEY"))
        #expect(!KeyNameValidator.isValid("MY.KEY"))
        #expect(!KeyNameValidator.isValid("MY KEY"))
        #expect(!KeyNameValidator.isValid("KEY\n"))
        #expect(!KeyNameValidator.isValid("키이름"))
        #expect(!KeyNameValidator.isValid("KEY=VALUE"))
    }

    @Test("maskSecret masks short and long secrets properly")
    func maskingBehavior() {
        #expect(maskSecret("") == "***")
        #expect(maskSecret("short") == "***")
        #expect(maskSecret("1234567890") == "***")
        #expect(maskSecret("12345678901") == "1234...8901")
        #expect(maskSecret("AIzaSyDummyExampleKeyValue123456789tNsg") == "AIza...tNsg")
    }

    @Test("trimTrailingNewlines strips trailing CR and LF only")
    func trimTrailingNewlines() {
        #expect(StandardSecretInputProvider.trimTrailingNewlines("secret\n") == "secret")
        #expect(StandardSecretInputProvider.trimTrailingNewlines("secret\r\n") == "secret")
        #expect(StandardSecretInputProvider.trimTrailingNewlines("secret\n\r\n") == "secret")
        #expect(StandardSecretInputProvider.trimTrailingNewlines("  secret  \n") == "  secret  ")
        #expect(StandardSecretInputProvider.trimTrailingNewlines("secret") == "secret")
    }
}
