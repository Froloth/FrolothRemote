import CoreImage
import CryptoKit
import Foundation
import ImageIO

/// Local input only. A comparison number is public, never a login OTP.
/// Neither the image nor the text belongs on the command line or in MCP.
enum RemotePairingInput {
    enum Failure: Error { case invalidInput }
    private static let maxInput = 4 * 1024 * 1024

    static func digestFromStandardInput() throws -> String {
        guard isatty(STDIN_FILENO) == 0 else { throw Failure.invalidInput }
        var input = Data()
        while let part = try FileHandle.standardInput.read(upToCount: 65_536), !part.isEmpty {
            guard input.count + part.count <= maxInput else { throw Failure.invalidInput }
            input.append(part)
        }
        return try digest(input)
    }

    static func digest(_ input: Data) throws -> String {
        guard !input.isEmpty, input.count <= maxInput else { throw Failure.invalidInput }
        var payload = input
        if input.starts(with: [0x89,0x50,0x4e,0x47]) || input.starts(with: [0xff,0xd8,0xff]) {
            guard let source = CGImageSourceCreateWithData(input as CFData, nil),
                  CGImageSourceGetCount(source) == 1,
                  let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
                  let width = properties[kCGImagePropertyPixelWidth] as? Int,
                  let height = properties[kCGImagePropertyPixelHeight] as? Int,
                  (1...4096).contains(width), (1...4096).contains(height), width * height <= 8_388_608,
                  let cg = CGImageSourceCreateImageAtIndex(source, 0, nil),
                  let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                                            options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
            else { throw Failure.invalidInput }
            let features = detector.features(in: CIImage(cgImage: cg))
            guard features.count == 1,
                  let message = (features[0] as? CIQRCodeFeature)?.messageString
            else { throw Failure.invalidInput }
            payload = Data(message.utf8)
        } else if payload.last == 10 {
            payload.removeLast()
            if payload.last == 13 { payload.removeLast() }
        }
        guard (1...2953).contains(payload.count), let text = String(data: payload, encoding: .utf8),
              text.rangeOfCharacter(from: CharacterSet.controlCharacters.union(.newlines)) == nil,
              text == text.trimmingCharacters(in: .whitespacesAndNewlines) else { throw Failure.invalidInput }
        return SHA256.hash(data: payload).map { String(format: "%02x", $0) }.joined()
    }
}
