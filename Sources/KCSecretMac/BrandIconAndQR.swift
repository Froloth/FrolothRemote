import AppKit
import CoreGraphics
import CoreImage
import Foundation
import KcSecretDesign
import SwiftUI

enum KCSecretMacBrandIcon {
    private static var resourceBundle: Bundle {
        #if SWIFT_PACKAGE
        Bundle.module
        #else
        Bundle.main
        #endif
    }

    static var nsImage: NSImage? {
        if let url = resourceBundle.url(forResource: "AppIcon", withExtension: "png"),
           let img = NSImage(contentsOf: url) {
            return img
        }
        if let url = resourceBundle.url(forResource: "AppIcon", withExtension: "icns"),
           let img = NSImage(contentsOf: url) {
            return img
        }
        return nil
    }

    @MainActor
    static func applyApplicationIcon() {
        if let icon = nsImage {
            NSApp.applicationIconImage = icon
        }
    }
}

enum PairingQRCodeRenderer {
    /// Renders a high-contrast QR code with a generous white quiet zone for reliable iPhone scanning.
    static func render(text: String, pixelSize: Int = 512, quietZoneModules: Int = 4) -> CGImage? {
        guard let data = text.data(using: .utf8),
              let filter = CIFilter(name: "CIQRCodeGenerator")
        else {
            return nil
        }
        filter.setValue(data, forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")

        guard let outputImage = filter.outputImage else { return nil }
        let rawExtent = outputImage.extent.integral
        guard rawExtent.width > 0, rawExtent.height > 0 else { return nil }

        let ciContext = CIContext(options: [.useSoftwareRenderer: false])
        guard let rawCG = ciContext.createCGImage(outputImage, from: rawExtent) else {
            return nil
        }

        let modules = Int(rawExtent.width)
        let totalModules = modules + quietZoneModules * 2
        let scale = max(1, pixelSize / max(1, totalModules))
        let canvasSize = totalModules * scale
        let qrSize = modules * scale
        let offset = quietZoneModules * scale

        let cs = CGColorSpaceCreateDeviceRGB()
        guard let ctx = CGContext(
            data: nil,
            width: canvasSize,
            height: canvasSize,
            bitsPerComponent: 8,
            bytesPerRow: 0,
            space: cs,
            bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue
        ) else {
            return nil
        }

        ctx.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
        ctx.fill(CGRect(x: 0, y: 0, width: canvasSize, height: canvasSize))

        ctx.interpolationQuality = .none
        ctx.draw(rawCG, in: CGRect(x: offset, y: offset, width: qrSize, height: qrSize))
        return ctx.makeImage()
    }
}

/// Dynamic Type–aware square frame; replaces fixed `.frame(width:height:)` so icon badges grow with text size.
struct ScaledSquareFrame: ViewModifier {
    @ScaledMetric private var side: CGFloat

    init(_ side: CGFloat, relativeTo style: Font.TextStyle) {
        _side = ScaledMetric(wrappedValue: side, relativeTo: style)
    }

    func body(content: Content) -> some View {
        content.frame(minWidth: side, maxWidth: side, minHeight: side, maxHeight: side)
    }
}

extension View {
    func scaledSquare(_ side: CGFloat, relativeTo style: Font.TextStyle = .body) -> some View {
        modifier(ScaledSquareFrame(side, relativeTo: style))
    }
}
