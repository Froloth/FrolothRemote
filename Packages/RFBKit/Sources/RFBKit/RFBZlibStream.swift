import Compression
import Foundation

/// Persistent RFC 1950 zlib stream decompressor backed by Apple's `Compression` framework (`COMPRESSION_ZLIB`).
///
/// Per RFC 6143 §7.7.6, ZRLE maintains a single zlib stream across all ZRLE rectangles for the lifetime
/// of an RFB connection, flushed with `Z_SYNC_FLUSH` after each rectangle.
///
/// Apple's `COMPRESSION_ZLIB` codec operates on raw RFC 1951 deflate streams (without the 2-byte
/// RFC 1950 zlib header or 4-byte Adler-32 trailer). This wrapper strips the initial RFC 1950 header
/// on the first chunk and feeds all subsequent deflate payloads through a persistent `compression_stream`.
public final class RFBZlibDecompressor {
    private let streamPtr: UnsafeMutablePointer<compression_stream>
    private var isInitialized = false
    private var hasConsumedZlibHeader = false
    private var headerBytes: [UInt8] = []
    private var remainingDictBytes = 0

    public init() throws {
        let ptr = UnsafeMutablePointer<compression_stream>.allocate(capacity: 1)
        memset(ptr, 0, MemoryLayout<compression_stream>.size)
        let status = compression_stream_init(ptr, COMPRESSION_STREAM_DECODE, COMPRESSION_ZLIB)
        guard status == COMPRESSION_STATUS_OK else {
            ptr.deallocate()
            throw RFBError.decompressionFailed("compression_stream_init failed with status \(status.rawValue)")
        }
        self.streamPtr = ptr
        self.isInitialized = true
    }

    deinit {
        if isInitialized {
            compression_stream_destroy(streamPtr)
        }
        streamPtr.deallocate()
    }

    /// Decompresses the next ZRLE chunk using the persistent stream state.
    public func decompress(_ compressedChunk: Data) throws -> Data {
        guard isInitialized else {
            throw RFBError.decompressionFailed("Decompressor stream is not initialized")
        }
        guard !compressedChunk.isEmpty else {
            return Data()
        }

        let bytes = Array(compressedChunk)
        var offset = 0

        // Consume RFC 1950 zlib header once at the start of the connection stream.
        if !hasConsumedZlibHeader {
            while headerBytes.count < 2 && offset < bytes.count {
                headerBytes.append(bytes[offset])
                offset += 1
            }
            if headerBytes.count < 2 {
                return Data()
            }
            let cmf = headerBytes[0]
            let flg = headerBytes[1]
            let cm = cmf & 0x0F
            let check = (UInt16(cmf) << 8) | UInt16(flg)
            guard cm == 8, check % 31 == 0 else {
                throw RFBError.decompressionFailed(
                    String(format: "Invalid RFC 1950 zlib header: 0x%02X 0x%02X", cmf, flg)
                )
            }
            if (flg & 0x20) != 0 {
                remainingDictBytes = 4
            }
            hasConsumedZlibHeader = true
        }

        if remainingDictBytes > 0 {
            let skip = min(remainingDictBytes, bytes.count - offset)
            offset += skip
            remainingDictBytes -= skip
            if remainingDictBytes > 0 {
                return Data()
            }
        }

        guard offset < bytes.count else {
            return Data()
        }

        let payloadCount = bytes.count - offset
        var output = Data()
        let chunkSize = 65_536
        var outBuffer = [UInt8](repeating: 0, count: chunkSize)

        try bytes.withUnsafeBufferPointer { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            streamPtr.pointee.src_ptr = base.advanced(by: offset)
            streamPtr.pointee.src_size = payloadCount

            while true {
                let status: compression_status = outBuffer.withUnsafeMutableBufferPointer { dstBuf in
                    streamPtr.pointee.dst_ptr = dstBuf.baseAddress!
                    streamPtr.pointee.dst_size = chunkSize
                    return compression_stream_process(streamPtr, 0)
                }

                let produced = chunkSize - streamPtr.pointee.dst_size
                if produced > 0 {
                    output.append(contentsOf: outBuffer[0..<produced])
                }

                switch status {
                case COMPRESSION_STATUS_OK:
                    // Keep draining if output buffer filled up or input remains.
                    if produced == chunkSize || streamPtr.pointee.src_size > 0 {
                        continue
                    }
                    return

                case COMPRESSION_STATUS_END:
                    // Deflate stream reached final block (remaining bytes, if any, are RFC 1950 Adler-32 trailer).
                    return

                default:
                    throw RFBError.decompressionFailed("compression_stream_process failed with status \(status.rawValue)")
                }
            }
        }

        return output
    }
}

/// RFC 1950 zlib single-shot / test helper using Apple's `Compression` framework (`COMPRESSION_ZLIB`).
public enum RFBZlibHelper: Sendable {
    /// Computes RFC 1950 Adler-32 checksum.
    public static func adler32(_ data: Data) -> UInt32 {
        let modAdler: UInt32 = 65521
        var a: UInt32 = 1
        var b: UInt32 = 0
        for byte in data {
            a = (a + UInt32(byte)) % modAdler
            b = (b + a) % modAdler
        }
        return (b << 16) | a
    }

    /// Compresses `data` into a standard RFC 1950 zlib payload (`0x78 0x9C` + raw deflate + Adler-32).
    public static func compressZlib(_ data: Data) throws -> Data {
        let streamPtr = UnsafeMutablePointer<compression_stream>.allocate(capacity: 1)
        memset(streamPtr, 0, MemoryLayout<compression_stream>.size)
        guard compression_stream_init(streamPtr, COMPRESSION_STREAM_ENCODE, COMPRESSION_ZLIB) == COMPRESSION_STATUS_OK else {
            streamPtr.deallocate()
            throw RFBError.decompressionFailed("Failed to initialize zlib encoder")
        }
        defer {
            compression_stream_destroy(streamPtr)
            streamPtr.deallocate()
        }

        var result = Data([0x78, 0x9C]) // Standard 32K window deflate zlib header
        let chunkSize = 65_536
        var outBuffer = [UInt8](repeating: 0, count: chunkSize)
        let inputBytes = Array(data)
        var sentinel: UInt8 = 0

        try withUnsafePointer(to: &sentinel) { sentinelPtr in
            try inputBytes.withUnsafeBufferPointer { srcBuf in
                streamPtr.pointee.src_ptr = srcBuf.baseAddress ?? sentinelPtr
                streamPtr.pointee.src_size = srcBuf.count

                while true {
                    let status: compression_status = outBuffer.withUnsafeMutableBufferPointer { dstBuf in
                        streamPtr.pointee.dst_ptr = dstBuf.baseAddress!
                        streamPtr.pointee.dst_size = chunkSize
                        return compression_stream_process(streamPtr, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                    }
                    let produced = chunkSize - streamPtr.pointee.dst_size
                    if produced > 0 {
                        result.append(contentsOf: outBuffer[0..<produced])
                    }
                    if status == COMPRESSION_STATUS_END {
                        break
                    } else if status != COMPRESSION_STATUS_OK {
                        throw RFBError.decompressionFailed("Failed to encode zlib stream: \(status.rawValue)")
                    }
                }
            }
        }

        result.appendBigEndian(adler32(data))
        return result
    }
}
