import Foundation
import Testing
import zlib
@testable import RFBKit

@Suite("RFB Framebuffer & Decoder Tests")
struct RFBDecoderTests {
    // MARK: - Helper: Persistent Zlib Sync-Flush Compressor (RFC 6143 §7.7.6 server simulation)

    private final class PersistentZlibServerEncoder {
        private var stream = z_stream()

        init() {
            let rc = deflateInit_(
                &stream,
                Z_DEFAULT_COMPRESSION,
                ZLIB_VERSION,
                Int32(MemoryLayout<z_stream>.size)
            )
            precondition(rc == Z_OK, "deflateInit_ failed: \(rc)")
        }

        deinit {
            deflateEnd(&stream)
        }

        func compressSyncFlush(_ input: Data) -> Data {
            var inputBytes = Array(input)
            var output = Data()
            var outBuf = [UInt8](repeating: 0, count: 16_384)

            inputBytes.withUnsafeMutableBufferPointer { srcPtr in
                stream.next_in = srcPtr.baseAddress
                stream.avail_in = uInt(srcPtr.count)

                repeat {
                    let produced: Int = outBuf.withUnsafeMutableBufferPointer { dstPtr in
                        stream.next_out = dstPtr.baseAddress
                        stream.avail_out = uInt(dstPtr.count)
                        let rc = deflate(&stream, Z_SYNC_FLUSH)
                        precondition(rc == Z_OK, "deflate Z_SYNC_FLUSH failed: \(rc)")
                        return dstPtr.count - Int(stream.avail_out)
                    }
                    if produced > 0 {
                        output.append(contentsOf: outBuf[0..<produced])
                    }
                } while stream.avail_out == 0
            }

            return output
        }
    }

    // MARK: - Raw Encoding

    @Test("Raw encoding writes BGRA32 pixels with opaque alpha and converts RGBA32 correctly")
    func rawEncodingBGRAAndRGBA() throws {
        let fb = RFBFramebuffer(width: 4, height: 4)

        // BGRA32 fast path: alpha byte 0x00 on wire should become 0xFF in framebuffer
        let bgraRaw = Data([
            0x10, 0x20, 0x30, 0x00, // (1,1): B=0x10, G=0x20, R=0x30
            0x40, 0x50, 0x60, 0x00, // (2,1): B=0x40, G=0x50, R=0x60
        ])
        try fb.applyRaw(rect: RFBRect(x: 1, y: 1, width: 2, height: 1), data: bgraRaw, pixelFormat: .bgra32)
        #expect(fb.pixel(x: 1, y: 1)! == (0x10, 0x20, 0x30, 0xFF))
        #expect(fb.pixel(x: 2, y: 1)! == (0x40, 0x50, 0x60, 0xFF))

        // RGBA32 generic conversion path: wire [R=0xAA, G=0xBB, B=0xCC, X=0x00] -> stored BGRA (0xCC, 0xBB, 0xAA, 0xFF)
        let rgbaRaw = Data([0xAA, 0xBB, 0xCC, 0x00])
        try fb.applyRaw(rect: RFBRect(x: 0, y: 0, width: 1, height: 1), data: rgbaRaw, pixelFormat: .rgba32)
        #expect(fb.pixel(x: 0, y: 0)! == (0xCC, 0xBB, 0xAA, 0xFF))
    }

    // MARK: - CopyRect Encoding

    @Test("CopyRect safely handles overlapping regions in all directions")
    func copyRectOverlapping() throws {
        let fb = RFBFramebuffer(width: 4, height: 4)
        // Paint a 2x2 unique pattern at (0, 0)
        let pattern = Data([
            1, 0, 0, 0,   2, 0, 0, 0,
            3, 0, 0, 0,   4, 0, 0, 0,
        ])
        try fb.applyRaw(rect: RFBRect(x: 0, y: 0, width: 2, height: 2), data: pattern, pixelFormat: .bgra32)

        // Overlapping shift down-right to (1, 1)
        try fb.applyCopyRect(destRect: RFBRect(x: 1, y: 1, width: 2, height: 2), srcX: 0, srcY: 0)
        #expect(fb.pixel(x: 1, y: 1)?.b == 1)
        #expect(fb.pixel(x: 2, y: 1)?.b == 2)
        #expect(fb.pixel(x: 1, y: 2)?.b == 3)
        #expect(fb.pixel(x: 2, y: 2)?.b == 4)

        // Overlapping shift up-left back to (0, 0) from (1, 1)
        try fb.applyCopyRect(destRect: RFBRect(x: 0, y: 0, width: 2, height: 2), srcX: 1, srcY: 1)
        #expect(fb.pixel(x: 0, y: 0)?.b == 1)
        #expect(fb.pixel(x: 1, y: 0)?.b == 2)
        #expect(fb.pixel(x: 0, y: 1)?.b == 3)
        #expect(fb.pixel(x: 1, y: 1)?.b == 4)
    }

    // MARK: - ZRLE Subencodings

    @Test("ZRLE subencoding 0 (raw) and 1 (solid) decode 3-byte CPIXELs accurately")
    func zrleRawAndSolid() throws {
        let fb = RFBFramebuffer(width: 4, height: 2)

        // Tile 2x2 at (0,0): subencoding 0 (raw), 4 CPIXELs [B, G, R]
        var rawTile = Data([0])
        rawTile.append(contentsOf: [
            0x01, 0x02, 0x03, // (0,0)
            0x04, 0x05, 0x06, // (1,0)
            0x07, 0x08, 0x09, // (0,1)
            0x0A, 0x0B, 0x0C, // (1,1)
        ])
        try fb.applyZRLE(rect: RFBRect(x: 0, y: 0, width: 2, height: 2), uncompressedData: rawTile, pixelFormat: .bgra32)
        #expect(fb.pixel(x: 0, y: 0)! == (0x01, 0x02, 0x03, 0xFF))
        #expect(fb.pixel(x: 1, y: 1)! == (0x0A, 0x0B, 0x0C, 0xFF))

        // Tile 2x2 at (2,0): subencoding 1 (solid)
        let solidTile = Data([1, 0xDE, 0xAD, 0xBE])
        try fb.applyZRLE(rect: RFBRect(x: 2, y: 0, width: 2, height: 2), uncompressedData: solidTile, pixelFormat: .bgra32)
        for y in 0..<2 {
            for x in 2..<4 {
                #expect(fb.pixel(x: x, y: y)! == (0xDE, 0xAD, 0xBE, 0xFF))
            }
        }
    }

    @Test("ZRLE packed palette subencodings (2 = 1-bit, 4 = 2-bit, 6 = 4-bit) with row byte padding")
    func zrlePackedPalettes() throws {
        let fb = RFBFramebuffer(width: 5, height: 3)

        // Subencoding 2 (1-bit per pixel, 5px wide -> 1 byte per row, MSB first)
        // Row 0: 1,0,1,0,1 -> 0b10101_000 = 0xA8
        // Row 1: 0,1,0,1,0 -> 0b01010_000 = 0x50
        var pal2 = Data([2])
        pal2.append(contentsOf: [0x11, 0x00, 0x00,  0x22, 0x00, 0x00]) // index 0, index 1
        pal2.append(contentsOf: [0xA8, 0x50])
        try fb.applyZRLE(rect: RFBRect(x: 0, y: 0, width: 5, height: 2), uncompressedData: pal2, pixelFormat: .bgra32)
        #expect(fb.pixel(x: 0, y: 0)?.b == 0x22)
        #expect(fb.pixel(x: 1, y: 0)?.b == 0x11)
        #expect(fb.pixel(x: 4, y: 0)?.b == 0x22)
        #expect(fb.pixel(x: 0, y: 1)?.b == 0x11)
        #expect(fb.pixel(x: 3, y: 1)?.b == 0x22)

        // Subencoding 4 (2-bit per pixel, 3px wide -> 1 byte per row: [0, 1, 2, pad] = 0b00_01_10_00 = 0x18)
        var pal4 = Data([4])
        pal4.append(contentsOf: [
            0x10, 0, 0,
            0x20, 0, 0,
            0x30, 0, 0,
            0x40, 0, 0,
        ])
        pal4.append(contentsOf: [0x18])
        try fb.applyZRLE(rect: RFBRect(x: 0, y: 2, width: 3, height: 1), uncompressedData: pal4, pixelFormat: .bgra32)
        #expect(fb.pixel(x: 0, y: 2)?.b == 0x10)
        #expect(fb.pixel(x: 1, y: 2)?.b == 0x20)
        #expect(fb.pixel(x: 2, y: 2)?.b == 0x30)

        // Subencoding 6 (4-bit per pixel, 2px wide -> 1 byte: [5, 3] = 0x53)
        var pal6 = Data([6])
        for i: UInt8 in 0..<6 {
            pal6.append(contentsOf: [i * 10, 0, 0])
        }
        pal6.append(0x53)
        try fb.applyZRLE(rect: RFBRect(x: 3, y: 2, width: 2, height: 1), uncompressedData: pal6, pixelFormat: .bgra32)
        #expect(fb.pixel(x: 3, y: 2)?.b == 50)
        #expect(fb.pixel(x: 4, y: 2)?.b == 30)
    }

    @Test("ZRLE subencoding 128 (plain RLE) handles multi-byte run lengths > 255")
    func zrlePlainRLELongRun() throws {
        // 20x20 tile = 400 pixels: first 300 pixels color A (run = 1 + 255 + 44), remaining 100 pixels color B (run = 1 + 99)
        let fb = RFBFramebuffer(width: 20, height: 20)
        var rle = Data([128])
        rle.append(contentsOf: [0xAA, 0x01, 0x02, 255, 44])
        rle.append(contentsOf: [0xBB, 0x03, 0x04, 99])

        try fb.applyZRLE(rect: RFBRect(x: 0, y: 0, width: 20, height: 20), uncompressedData: rle, pixelFormat: .bgra32)
        #expect(fb.pixel(x: 0, y: 0)! == (0xAA, 0x01, 0x02, 0xFF))
        #expect(fb.pixel(x: 19, y: 14)! == (0xAA, 0x01, 0x02, 0xFF)) // pixel index 299
        #expect(fb.pixel(x: 0, y: 15)! == (0xBB, 0x03, 0x04, 0xFF))  // pixel index 300
        #expect(fb.pixel(x: 19, y: 19)! == (0xBB, 0x03, 0x04, 0xFF)) // pixel index 399
    }

    @Test("ZRLE subencoding 131 (palette RLE) decodes single pixels and runs")
    func zrlePaletteRLE() throws {
        // 4x2 tile = 8 pixels, palette size = 131 - 128 = 3
        let fb = RFBFramebuffer(width: 4, height: 2)
        var prle = Data([131])
        prle.append(contentsOf: [
            0x10, 0x00, 0x00, // 0
            0x20, 0x00, 0x00, // 1
            0x30, 0x00, 0x00, // 2
        ])
        // Pixel 0: single index 2 (0x02)
        // Pixels 1..5: run of 5 index 0 (0x80 | 0, length byte = 4 -> 1 + 4 = 5)
        // Pixels 6..7: run of 2 index 1 (0x80 | 1, length byte = 1 -> 1 + 1 = 2)
        prle.append(contentsOf: [0x02, 0x80, 4, 0x81, 1])

        try fb.applyZRLE(rect: RFBRect(x: 0, y: 0, width: 4, height: 2), uncompressedData: prle, pixelFormat: .bgra32)
        #expect(fb.pixel(x: 0, y: 0)?.b == 0x30)
        #expect(fb.pixel(x: 1, y: 0)?.b == 0x10)
        #expect(fb.pixel(x: 1, y: 1)?.b == 0x10)
        #expect(fb.pixel(x: 2, y: 1)?.b == 0x20)
        #expect(fb.pixel(x: 3, y: 1)?.b == 0x20)
    }

    @Test("Persistent zlib stream preserves LZ77 dictionary across multiple ZRLE updates")
    func zrlePersistentZlibStream() throws {
        let serverEncoder = PersistentZlibServerEncoder()
        let clientDecompressor = try RFBZlibDecompressor()
        let fb = RFBFramebuffer(width: 100, height: 80)

        // Rect 1: 70x70 (> 64x64 -> 4 tiles: 64x64, 6x64, 64x6, 6x6), each solid color
        let payload1 = Data([
            1, 0x10, 0x20, 0x30,
            1, 0x40, 0x50, 0x60,
            1, 0x70, 0x80, 0x90,
            1, 0xA0, 0xB0, 0xC0,
        ])
        let compressed1 = serverEncoder.compressSyncFlush(payload1)

        // Rect 2: repeats a distinctive raw pattern referencing Rect 1's zlib stream state
        var payload2 = Data([0])
        for i in 0..<(10 * 10) {
            payload2.append(contentsOf: [UInt8(i % 256), 0x20, 0x30])
        }
        let compressed2 = serverEncoder.compressSyncFlush(payload2)

        // Rect 3: exact duplicate of payload2 — should compress tightly via LZ77 back-references into Rect 2!
        let compressed3 = serverEncoder.compressSyncFlush(payload2)
        #expect(compressed3.count < compressed2.count)

        let out1 = try clientDecompressor.decompress(compressed1)
        let out2 = try clientDecompressor.decompress(compressed2)
        let out3 = try clientDecompressor.decompress(compressed3)

        #expect(out1 == payload1)
        #expect(out2 == payload2)
        #expect(out3 == payload2)

        try fb.applyZRLE(rect: RFBRect(x: 0, y: 0, width: 70, height: 70), uncompressedData: out1, pixelFormat: .bgra32)
        #expect(fb.pixel(x: 0, y: 0)! == (0x10, 0x20, 0x30, 0xFF))
        #expect(fb.pixel(x: 65, y: 0)! == (0x40, 0x50, 0x60, 0xFF))
        #expect(fb.pixel(x: 0, y: 65)! == (0x70, 0x80, 0x90, 0xFF))
        #expect(fb.pixel(x: 69, y: 69)! == (0xA0, 0xB0, 0xC0, 0xFF))

        try fb.applyZRLE(rect: RFBRect(x: 70, y: 0, width: 10, height: 10), uncompressedData: out3, pixelFormat: .bgra32)
        #expect(fb.pixel(x: 70, y: 0)! == (0, 0x20, 0x30, 0xFF))
        #expect(fb.pixel(x: 79, y: 9)! == (99, 0x20, 0x30, 0xFF))
    }
}
