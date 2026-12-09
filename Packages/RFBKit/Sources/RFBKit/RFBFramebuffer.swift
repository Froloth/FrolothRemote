import Foundation
import Synchronization

/// Thread-safe BGRA8 (`[B, G, R, A]`) framebuffer storage with RFB Raw, CopyRect, and ZRLE decoders.
///
/// The internal layout matches `MTLPixelFormat.bgra8Unorm` directly so Metal can upload dirty
/// rectangles via `MTLTexture.replace(region:mipmapLevel:withBytes:bytesPerRow:)` without
/// copying the entire framebuffer.
public final class RFBFramebuffer: Sendable {
    private struct Storage {
        var width: Int
        var height: Int
        var pixels: [UInt8] // width * height * 4, BGRA8Unorm
    }

    private let lock: Mutex<Storage>

    public init(width: Int = 0, height: Int = 0) {
        let count = max(0, width) * max(0, height) * 4
        var initial = [UInt8](repeating: 0, count: count)
        // Initialize alpha channel to 0xFF (opaque black)
        var i = 3
        while i < count {
            initial[i] = 0xFF
            i += 4
        }
        self.lock = Mutex(Storage(width: max(0, width), height: max(0, height), pixels: initial))
    }

    public var size: (width: Int, height: Int) {
        lock.withLock { ($0.width, $0.height) }
    }

    /// Resizes the framebuffer (used on `ServerInit` and `DesktopSize (-223)` updates).
    public func resize(width: Int, height: Int) {
        let w = max(0, width)
        let h = max(0, height)
        lock.withLock { storage in
            storage.width = w
            storage.height = h
            var buffer = [UInt8](repeating: 0, count: w * h * 4)
            var i = 3
            while i < buffer.count {
                buffer[i] = 0xFF
                i += 4
            }
            storage.pixels = buffer
        }
    }

    /// Provides zero-copy locked read access to the BGRA8 framebuffer for Metal texture uploads.
    public func withLockedPixels<T: Sendable>(
        _ body: (_ width: Int, _ height: Int, _ baseAddress: UnsafeRawPointer?, _ bytesPerRow: Int) throws -> T
    ) rethrows -> T {
        try lock.withLock { storage in
            let bytesPerRow = storage.width * 4
            return try storage.pixels.withUnsafeBytes { rawBuf in
                try body(storage.width, storage.height, rawBuf.baseAddress, bytesPerRow)
            }
        }
    }

    /// Reads a single pixel as `(b, g, r, a)` for inspection and tests.
    public func pixel(x: Int, y: Int) -> (b: UInt8, g: UInt8, r: UInt8, a: UInt8)? {
        lock.withLock { storage in
            guard x >= 0, y >= 0, x < storage.width, y < storage.height else { return nil }
            let idx = (y * storage.width + x) * 4
            return (storage.pixels[idx], storage.pixels[idx + 1], storage.pixels[idx + 2], storage.pixels[idx + 3])
        }
    }

    /// Samples a 5x5 grid across the framebuffer and returns `true` if any sampled pixel is non-black.
    public func hasNonBlackSample() -> Bool {
        lock.withLock { storage in
            guard storage.width > 0, storage.height > 0 else { return false }
            let steps = 5
            for gy in 0..<steps {
                let y = min(storage.height - 1, (gy * storage.height) / steps + storage.height / (steps * 2))
                for gx in 0..<steps {
                    let x = min(storage.width - 1, (gx * storage.width) / steps + storage.width / (steps * 2))
                    let idx = (y * storage.width + x) * 4
                    if idx + 2 < storage.pixels.count,
                       (storage.pixels[idx] | storage.pixels[idx + 1] | storage.pixels[idx + 2]) != 0 {
                        return true
                    }
                }
            }
            return false
        }
    }

    // MARK: - Raw Encoding (0)

    public func applyRaw(rect: RFBRect, data: Data, pixelFormat: RFBPixelFormat) throws {
        guard !rect.isEmpty else { return }
        let bpp = pixelFormat.bytesPerPixel
        guard bpp == 1 || bpp == 2 || bpp == 4 else {
            throw RFBError.invalidData("Unsupported bitsPerPixel: \(pixelFormat.bitsPerPixel)")
        }
        let expectedBytes = rect.width * rect.height * bpp
        guard data.count >= expectedBytes else {
            throw RFBError.invalidData("Raw rect expected \(expectedBytes) bytes, got \(data.count)")
        }

        let isFastBGRA = (pixelFormat == .bgra32)
        let bytes = Array(data)

        try lock.withLock { storage in
            try validate(rect: rect, in: storage)
            let stride = storage.width * 4

            if isFastBGRA {
                for row in 0..<rect.height {
                    let srcRowStart = row * rect.width * 4
                    let dstRowStart = (rect.y + row) * stride + rect.x * 4
                    for col in 0..<rect.width {
                        let s = srcRowStart + col * 4
                        let d = dstRowStart + col * 4
                        storage.pixels[d] = bytes[s]
                        storage.pixels[d + 1] = bytes[s + 1]
                        storage.pixels[d + 2] = bytes[s + 2]
                        storage.pixels[d + 3] = 0xFF
                    }
                }
            } else {
                var srcIndex = 0
                for row in 0..<rect.height {
                    let dstRowStart = (rect.y + row) * stride + rect.x * 4
                    for col in 0..<rect.width {
                        let rawValue = Self.readPixelValue(bytes: bytes, offset: srcIndex, bpp: bpp, bigEndian: pixelFormat.isBigEndian)
                        srcIndex += bpp
                        let (b, g, r, a) = pixelFormat.toBGRA8(rawValue)
                        let d = dstRowStart + col * 4
                        storage.pixels[d] = b
                        storage.pixels[d + 1] = g
                        storage.pixels[d + 2] = r
                        storage.pixels[d + 3] = a
                    }
                }
            }
        }
    }

    // MARK: - CopyRect Encoding (1)

    public func applyCopyRect(destRect: RFBRect, srcX: Int, srcY: Int) throws {
        guard !destRect.isEmpty else { return }
        let srcRect = RFBRect(x: srcX, y: srcY, width: destRect.width, height: destRect.height)

        try lock.withLock { storage in
            try validate(rect: srcRect, in: storage)
            try validate(rect: destRect, in: storage)

            let stride = storage.width * 4
            let rowByteCount = destRect.width * 4
            // Copy into a temporary buffer to guarantee overlap safety in all directions.
            var temp = [UInt8](repeating: 0, count: rowByteCount * destRect.height)
            for row in 0..<destRect.height {
                let srcOffset = (srcY + row) * stride + srcX * 4
                let tmpOffset = row * rowByteCount
                temp[tmpOffset..<(tmpOffset + rowByteCount)] = storage.pixels[srcOffset..<(srcOffset + rowByteCount)]
            }
            for row in 0..<destRect.height {
                let dstOffset = (destRect.y + row) * stride + destRect.x * 4
                let tmpOffset = row * rowByteCount
                storage.pixels[dstOffset..<(dstOffset + rowByteCount)] = temp[tmpOffset..<(tmpOffset + rowByteCount)]
            }
        }
    }

    // MARK: - ZRLE Encoding (16, RFC 6143 §7.7.6)

    public func applyZRLE(rect: RFBRect, uncompressedData: Data, pixelFormat: RFBPixelFormat) throws {
        guard !rect.isEmpty else { return }
        let bytes = Array(uncompressedData)
        var cursor = 0

        let cpixelMode = pixelFormat.cpixelMode
        let cpixelSize = cpixelMode.byteCount

        func readByte() throws -> UInt8 {
            guard cursor < bytes.count else {
                throw RFBError.invalidData("ZRLE stream truncated at byte \(cursor)")
            }
            let b = bytes[cursor]
            cursor += 1
            return b
        }

        func readCPixel() throws -> (b: UInt8, g: UInt8, r: UInt8, a: UInt8) {
            guard cursor + cpixelSize <= bytes.count else {
                throw RFBError.invalidData("ZRLE stream truncated reading CPIXEL at byte \(cursor)")
            }
            let rawValue: UInt32
            switch cpixelMode {
            case .threeByteLeastSignificant:
                if pixelFormat.isBigEndian {
                    rawValue = (UInt32(bytes[cursor]) << 16)
                        | (UInt32(bytes[cursor + 1]) << 8)
                        | UInt32(bytes[cursor + 2])
                } else {
                    rawValue = UInt32(bytes[cursor])
                        | (UInt32(bytes[cursor + 1]) << 8)
                        | (UInt32(bytes[cursor + 2]) << 16)
                }
            case .threeByteMostSignificant:
                if pixelFormat.isBigEndian {
                    rawValue = (UInt32(bytes[cursor]) << 24)
                        | (UInt32(bytes[cursor + 1]) << 16)
                        | (UInt32(bytes[cursor + 2]) << 8)
                } else {
                    rawValue = (UInt32(bytes[cursor]) << 8)
                        | (UInt32(bytes[cursor + 1]) << 16)
                        | (UInt32(bytes[cursor + 2]) << 24)
                }
            case .fullPixel(let bpp):
                rawValue = Self.readPixelValue(bytes: bytes, offset: cursor, bpp: bpp, bigEndian: pixelFormat.isBigEndian)
            }
            cursor += cpixelSize
            return pixelFormat.toBGRA8(rawValue)
        }

        func readRunLength() throws -> Int {
            var length = 1
            while true {
                let b = try readByte()
                length += Int(b)
                if b != 255 {
                    break
                }
            }
            return length
        }

        try lock.withLock { storage in
            try validate(rect: rect, in: storage)
            let stride = storage.width * 4

            @inline(__always)
            func writePixel(x: Int, y: Int, _ px: (b: UInt8, g: UInt8, r: UInt8, a: UInt8)) {
                let d = y * stride + x * 4
                storage.pixels[d] = px.b
                storage.pixels[d + 1] = px.g
                storage.pixels[d + 2] = px.r
                storage.pixels[d + 3] = px.a
            }

            var tileY = rect.y
            while tileY < rect.y + rect.height {
                let tileH = min(64, rect.y + rect.height - tileY)
                var tileX = rect.x
                while tileX < rect.x + rect.width {
                    let tileW = min(64, rect.x + rect.width - tileX)
                    let tilePixelCount = tileW * tileH
                    let subencoding = try readByte()

                    switch subencoding {
                    case 0:
                        // Raw tile
                        for ty in 0..<tileH {
                            for tx in 0..<tileW {
                                let px = try readCPixel()
                                writePixel(x: tileX + tx, y: tileY + ty, px)
                            }
                        }

                    case 1:
                        // Solid single-color tile
                        let px = try readCPixel()
                        for ty in 0..<tileH {
                            for tx in 0..<tileW {
                                writePixel(x: tileX + tx, y: tileY + ty, px)
                            }
                        }

                    case 2...16:
                        // Packed palette tile
                        let paletteSize = Int(subencoding)
                        var palette = [(b: UInt8, g: UInt8, r: UInt8, a: UInt8)]()
                        palette.reserveCapacity(paletteSize)
                        for _ in 0..<paletteSize {
                            palette.append(try readCPixel())
                        }

                        let bitsPerIndex: Int
                        let mask: UInt8
                        if paletteSize == 2 {
                            bitsPerIndex = 1
                            mask = 0x01
                        } else if paletteSize <= 4 {
                            bitsPerIndex = 2
                            mask = 0x03
                        } else {
                            bitsPerIndex = 4
                            mask = 0x0F
                        }

                        for ty in 0..<tileH {
                            var currentByte: UInt8 = 0
                            var bitsRemaining = 0
                            for tx in 0..<tileW {
                                if bitsRemaining == 0 {
                                    currentByte = try readByte()
                                    bitsRemaining = 8
                                }
                                bitsRemaining -= bitsPerIndex
                                let idx = Int((currentByte >> bitsRemaining) & mask)
                                guard idx < palette.count else {
                                    throw RFBError.invalidData("ZRLE packed palette index \(idx) out of bounds (\(palette.count))")
                                }
                                writePixel(x: tileX + tx, y: tileY + ty, palette[idx])
                            }
                        }

                    case 128:
                        // Plain RLE tile
                        var written = 0
                        while written < tilePixelCount {
                            let px = try readCPixel()
                            let runLength = try readRunLength()
                            guard written + runLength <= tilePixelCount else {
                                throw RFBError.invalidData("ZRLE plain RLE overflow: \(written + runLength) > \(tilePixelCount)")
                            }
                            for _ in 0..<runLength {
                                let tx = written % tileW
                                let ty = written / tileW
                                writePixel(x: tileX + tx, y: tileY + ty, px)
                                written += 1
                            }
                        }

                    case 130...255:
                        // Palette RLE tile
                        let paletteSize = Int(subencoding) - 128
                        var palette = [(b: UInt8, g: UInt8, r: UInt8, a: UInt8)]()
                        palette.reserveCapacity(paletteSize)
                        for _ in 0..<paletteSize {
                            palette.append(try readCPixel())
                        }

                        var written = 0
                        while written < tilePixelCount {
                            let indexByte = try readByte()
                            let isRun = (indexByte & 0x80) != 0
                            let paletteIdx = Int(indexByte & 0x7F)
                            guard paletteIdx < palette.count else {
                                throw RFBError.invalidData("ZRLE palette RLE index \(paletteIdx) out of bounds (\(palette.count))")
                            }
                            let px = palette[paletteIdx]
                            let runLength = isRun ? try readRunLength() : 1
                            guard written + runLength <= tilePixelCount else {
                                throw RFBError.invalidData("ZRLE palette RLE overflow: \(written + runLength) > \(tilePixelCount)")
                            }
                            for _ in 0..<runLength {
                                let tx = written % tileW
                                let ty = written / tileW
                                writePixel(x: tileX + tx, y: tileY + ty, px)
                                written += 1
                            }
                        }

                    default:
                        throw RFBError.invalidData("Invalid ZRLE tile subencoding: \(subencoding)")
                    }

                    tileX += 64
                }
                tileY += 64
            }
        }
    }

    // MARK: - Helpers

    private func validate(rect: RFBRect, in storage: Storage) throws {
        guard rect.x >= 0, rect.y >= 0,
              rect.x + rect.width <= storage.width,
              rect.y + rect.height <= storage.height else {
            throw RFBError.invalidData(
                "Rect (\(rect.x),\(rect.y) \(rect.width)x\(rect.height)) exceeds framebuffer \(storage.width)x\(storage.height)"
            )
        }
    }

    @inline(__always)
    private static func readPixelValue(bytes: [UInt8], offset: Int, bpp: Int, bigEndian: Bool) -> UInt32 {
        switch bpp {
        case 1:
            return UInt32(bytes[offset])
        case 2:
            if bigEndian {
                return (UInt32(bytes[offset]) << 8) | UInt32(bytes[offset + 1])
            } else {
                return UInt32(bytes[offset]) | (UInt32(bytes[offset + 1]) << 8)
            }
        case 4:
            if bigEndian {
                return (UInt32(bytes[offset]) << 24)
                    | (UInt32(bytes[offset + 1]) << 16)
                    | (UInt32(bytes[offset + 2]) << 8)
                    | UInt32(bytes[offset + 3])
            } else {
                return UInt32(bytes[offset])
                    | (UInt32(bytes[offset + 1]) << 8)
                    | (UInt32(bytes[offset + 2]) << 16)
                    | (UInt32(bytes[offset + 3]) << 24)
            }
        default:
            return 0
        }
    }
}
