import CoreImage
import XCTest
@testable import KcSecretCore

final class RemotePairingInputTests: XCTestCase {
    func testPayloadAndImageHaveSameDigest() throws {
        let payload = Data("abc".utf8)
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        XCTAssertEqual(try RemotePairingInput.digest(payload), digest)
        XCTAssertEqual(try RemotePairingInput.digest(Data("abc\r\n".utf8)), digest)
        let generator = try XCTUnwrap(CIFilter(name: "CIQRCodeGenerator"))
        generator.setValue(payload, forKey: "inputMessage")
        let qr = try XCTUnwrap(generator.outputImage).transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        let background = CIImage(color: .white).cropped(to: qr.extent.insetBy(dx: -40, dy: -40))
        let image = try XCTUnwrap(CIContext().pngRepresentation(of: qr.composited(over: background), format: .RGBA8,
            colorSpace: CGColorSpaceCreateDeviceRGB()))
        XCTAssertEqual(try RemotePairingInput.digest(image), digest)
    }

    func testRejectsEmptyMultilineOversizeAndMalformedInputs() {
        for input in [Data(), Data("abc\ndef".utf8), Data(" \r\n".utf8), Data(repeating: 65, count: 2954),
                      Data([0x89,0x50,0x4e,0x47]), Data([0xff,0xd8,0xff]), Data([65,0,66])] {
            XCTAssertThrowsError(try RemotePairingInput.digest(input))
        }
    }
}
