import Foundation

/// Errors thrown by `RFBKit` during transport, handshake, authentication, and decoding.
public enum RFBError: Error, LocalizedError, Equatable, Sendable {
    case invalidProtocolVersion(String)
    case unsupportedProtocolVersion(major: Int, minor: Int)
    case serverRejected(String)
    case unsupportedSecurityTypes(offered: [UInt8], requested: RFBSecurityType)
    case authenticationFailed(String)
    case invalidCredentials(String)
    case cryptoError(String)
    case invalidMessageType(UInt8)
    case unsupportedEncoding(Int32)
    case invalidData(String)
    case decompressionFailed(String)
    case unexpectedEOF
    case connectionClosed
    case transportError(String)
    case connectionTimeout
    case trustPolicyRejected(securityType: RFBSecurityType, policy: RFBTrustPolicy)

    public var errorDescription: String? {
        switch self {
        case .invalidProtocolVersion(let banner):
            return "Invalid RFB protocol banner: \(banner)"
        case .unsupportedProtocolVersion(let major, let minor):
            return "Unsupported RFB protocol version: \(major).\(minor)"
        case .serverRejected(let reason):
            return reason.isEmpty ? "Server rejected the connection." : "Server rejected connection: \(reason)"
        case .unsupportedSecurityTypes(let offered, let requested):
            let names = offered.map { RFBSecurityType(rawValue: $0)?.displayName ?? "Type \($0)" }.joined(separator: ", ")
            return "Server offered [\(names)], which does not include \(requested.displayName)."
        case .authenticationFailed(let reason):
            return reason.isEmpty ? "Authentication failed." : "Authentication failed: \(reason)"
        case .invalidCredentials(let detail):
            return "Invalid credentials: \(detail)"
        case .cryptoError(let detail):
            return "Cryptography error: \(detail)"
        case .invalidMessageType(let type):
            return "Unsupported server message type: \(type)"
        case .unsupportedEncoding(let encoding):
            return "Unsupported framebuffer encoding: \(encoding)"
        case .invalidData(let detail):
            return "Invalid RFB data: \(detail)"
        case .decompressionFailed(let detail):
            return "ZRLE decompression failed: \(detail)"
        case .unexpectedEOF:
            return "Unexpected end of stream from VNC server."
        case .connectionClosed:
            return "Connection closed."
        case .transportError(let detail):
            return "Network error: \(detail)"
        case .connectionTimeout:
            return "Timed out connecting to VNC server."
        case .trustPolicyRejected(let securityType, let policy):
            return "Trust policy \(policy.rawValue) does not permit \(securityType.displayName)."
        }
    }
}

/// RFB security type identifiers (RFC 6143 §7.1.2 + Apple ARD Type 30).
public enum RFBSecurityType: UInt8, Sendable, Equatable, Hashable, CaseIterable {
    case invalid = 0
    case none = 1
    case vncAuthentication = 2
    case appleDH = 30

    public var displayName: String {
        switch self {
        case .invalid: return "Invalid (0)"
        case .none: return "None (1)"
        case .vncAuthentication: return "VNC Password (2)"
        case .appleDH: return "Apple Account / ARD (30)"
        }
    }
}

/// Authentication method and credentials configured for a connection.
public enum RFBAuthMethod: Sendable, Equatable {
    case none
    case vncPassword(String)
    case appleDH(username: String, password: String)

    public var securityType: RFBSecurityType {
        switch self {
        case .none: return .none
        case .vncPassword: return .vncAuthentication
        case .appleDH: return .appleDH
        }
    }
}

/// RFB protocol version parsed from the 12-byte handshake banner.
public struct RFBProtocolVersion: Sendable, Equatable {
    public let major: Int
    public let minor: Int

    public static let v3_8 = RFBProtocolVersion(major: 3, minor: 8)

    public init(major: Int, minor: Int) {
        self.major = major
        self.minor = minor
    }

    /// Parses a 12-byte RFB version banner such as `"RFB 003.008\n"` or macOS `"RFB 003.889\n"`.
    public static func parse(_ data: Data) throws -> RFBProtocolVersion {
        guard data.count == 12, let string = String(data: data, encoding: .ascii) else {
            throw RFBError.invalidProtocolVersion("<non-ascii or wrong length: \(data.count)>")
        }
        guard string.hasPrefix("RFB "), string.hasSuffix("\n") else {
            throw RFBError.invalidProtocolVersion(string)
        }
        let body = string.dropFirst(4).dropLast(1)
        let parts = body.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 2,
              parts[0].count == 3, parts[1].count == 3,
              let major = Int(parts[0]),
              let minor = Int(parts[1]) else {
            throw RFBError.invalidProtocolVersion(string)
        }
        return RFBProtocolVersion(major: major, minor: minor)
    }

    public var wireData: Data {
        let formatted = String(format: "RFB %03d.%03d\n", major, minor)
        return Data(formatted.utf8)
    }
}

/// RFB pixel format structure (16 bytes on the wire, RFC 6143 §7.4).
public struct RFBPixelFormat: Sendable, Equatable {
    public var bitsPerPixel: UInt8
    public var depth: UInt8
    public var isBigEndian: Bool
    public var isTrueColor: Bool
    public var redMax: UInt16
    public var greenMax: UInt16
    public var blueMax: UInt16
    public var redShift: UInt8
    public var greenShift: UInt8
    public var blueShift: UInt8

    public init(
        bitsPerPixel: UInt8,
        depth: UInt8,
        isBigEndian: Bool,
        isTrueColor: Bool,
        redMax: UInt16,
        greenMax: UInt16,
        blueMax: UInt16,
        redShift: UInt8,
        greenShift: UInt8,
        blueShift: UInt8
    ) {
        self.bitsPerPixel = bitsPerPixel
        self.depth = depth
        self.isBigEndian = isBigEndian
        self.isTrueColor = isTrueColor
        self.redMax = redMax
        self.greenMax = greenMax
        self.blueMax = blueMax
        self.redShift = redShift
        self.greenShift = greenShift
        self.blueShift = blueShift
    }

    /// 32-bit little-endian BGRA (`[B, G, R, X]`), matching `MTLPixelFormat.bgra8Unorm`.
    public static let bgra32 = RFBPixelFormat(
        bitsPerPixel: 32,
        depth: 24,
        isBigEndian: false,
        isTrueColor: true,
        redMax: 255,
        greenMax: 255,
        blueMax: 255,
        redShift: 16,
        greenShift: 8,
        blueShift: 0
    )

    /// 32-bit little-endian RGBA (`[R, G, B, X]`).
    public static let rgba32 = RFBPixelFormat(
        bitsPerPixel: 32,
        depth: 24,
        isBigEndian: false,
        isTrueColor: true,
        redMax: 255,
        greenMax: 255,
        blueMax: 255,
        redShift: 0,
        greenShift: 8,
        blueShift: 16
    )

    /// 16-bit little-endian RGB565 (`R:5 G:6 B:5`), halving raw pixel size for faster WAN updates.
    public static let rgb565 = RFBPixelFormat(
        bitsPerPixel: 16,
        depth: 16,
        isBigEndian: false,
        isTrueColor: true,
        redMax: 31,
        greenMax: 63,
        blueMax: 31,
        redShift: 11,
        greenShift: 5,
        blueShift: 0
    )

    public var bytesPerPixel: Int {
        Int(bitsPerPixel) / 8
    }

    public func encode() -> Data {
        var data = Data(capacity: 16)
        data.append(bitsPerPixel)
        data.append(depth)
        data.append(isBigEndian ? 1 : 0)
        data.append(isTrueColor ? 1 : 0)
        data.appendBigEndian(redMax)
        data.appendBigEndian(greenMax)
        data.appendBigEndian(blueMax)
        data.append(redShift)
        data.append(greenShift)
        data.append(blueShift)
        data.append(contentsOf: [0, 0, 0])
        return data
    }

    public static func decode(from data: Data) throws -> RFBPixelFormat {
        guard data.count == 16 else {
            throw RFBError.invalidData("Expected 16 bytes for PixelFormat, got \(data.count)")
        }
        let b = Array(data)
        return RFBPixelFormat(
            bitsPerPixel: b[0],
            depth: b[1],
            isBigEndian: b[2] != 0,
            isTrueColor: b[3] != 0,
            redMax: (UInt16(b[4]) << 8) | UInt16(b[5]),
            greenMax: (UInt16(b[6]) << 8) | UInt16(b[7]),
            blueMax: (UInt16(b[8]) << 8) | UInt16(b[9]),
            redShift: b[10],
            greenShift: b[11],
            blueShift: b[12]
        )
    }

    /// Converts a raw pixel integer value (already assembled with endianness) into BGRA8 components `[B, G, R, 0xFF]`.
    @inline(__always)
    public func toBGRA8(_ rawValue: UInt32) -> (b: UInt8, g: UInt8, r: UInt8, a: UInt8) {
        let rRaw = (rawValue >> UInt32(redShift)) & UInt32(redMax)
        let gRaw = (rawValue >> UInt32(greenShift)) & UInt32(greenMax)
        let bRaw = (rawValue >> UInt32(blueShift)) & UInt32(blueMax)

        let r: UInt8 = redMax == 255 ? UInt8(rRaw) : (redMax == 0 ? 0 : UInt8((rRaw * 255) / UInt32(redMax)))
        let g: UInt8 = greenMax == 255 ? UInt8(gRaw) : (greenMax == 0 ? 0 : UInt8((gRaw * 255) / UInt32(greenMax)))
        let b: UInt8 = blueMax == 255 ? UInt8(bRaw) : (blueMax == 0 ? 0 : UInt8((bRaw * 255) / UInt32(blueMax)))
        return (b, g, r, 0xFF)
    }

    /// Bitmask covering all RGB bits of a 32-bit pixel.
    public var rgbBitMask: UInt32 {
        (UInt32(redMax) << UInt32(redShift))
            | (UInt32(greenMax) << UInt32(greenShift))
            | (UInt32(blueMax) << UInt32(blueShift))
    }

    /// CPIXEL encoding mode per RFC 6143 §7.7.6.
    public enum CPixelMode: Sendable, Equatable {
        case fullPixel(bytes: Int)
        case threeByteLeastSignificant
        case threeByteMostSignificant

        public var byteCount: Int {
            switch self {
            case .fullPixel(let bytes): return bytes
            case .threeByteLeastSignificant, .threeByteMostSignificant: return 3
            }
        }
    }

    public var cpixelMode: CPixelMode {
        guard isTrueColor, bitsPerPixel == 32, depth <= 24 else {
            return .fullPixel(bytes: bytesPerPixel)
        }
        let mask = rgbBitMask
        if (mask & 0xFF00_0000) == 0 {
            return .threeByteLeastSignificant
        }
        if (mask & 0x0000_00FF) == 0 {
            return .threeByteMostSignificant
        }
        return .fullPixel(bytes: 4)
    }
}

/// RFB encoding identifiers (RFC 6143 §7.7 + Zlib + DesktopSize).
public enum RFBEncoding: Int32, Sendable, Equatable, Hashable {
    case raw = 0
    case copyRect = 1
    case zlib = 6
    case zrle = 16
    case desktopSize = -223
}

/// Integer rectangle in framebuffer pixel coordinates.
public struct RFBRect: Sendable, Equatable, Hashable {
    public var x: Int
    public var y: Int
    public var width: Int
    public var height: Int

    public init(x: Int, y: Int, width: Int, height: Int) {
        self.x = x
        self.y = y
        self.width = width
        self.height = height
    }

    public var isEmpty: Bool {
        width <= 0 || height <= 0
    }
}

/// Server metadata received in `ServerInit`.
public struct RFBServerInfo: Sendable, Equatable {
    public let name: String
    public let width: Int
    public let height: Int
    public let serverPixelFormat: RFBPixelFormat
    public let protocolVersion: RFBProtocolVersion
    public let negotiatedSecurityType: RFBSecurityType

    public init(
        name: String,
        width: Int,
        height: Int,
        serverPixelFormat: RFBPixelFormat,
        protocolVersion: RFBProtocolVersion,
        negotiatedSecurityType: RFBSecurityType
    ) {
        self.name = name
        self.width = width
        self.height = height
        self.serverPixelFormat = serverPixelFormat
        self.protocolVersion = protocolVersion
        self.negotiatedSecurityType = negotiatedSecurityType
    }
}

/// Connection lifecycle state reported by `RFBClient`.
public enum RFBConnectionState: Sendable, Equatable {
    case disconnected
    case connecting
    case authenticating
    case connected(RFBServerInfo)
    case failed(String)
}

/// Mouse/pointer button bitmask per RFC 6143 §7.5.5.
public struct RFBPointerButtonMask: OptionSet, Sendable, Equatable {
    public let rawValue: UInt8

    public init(rawValue: UInt8) {
        self.rawValue = rawValue
    }

    public static let left = RFBPointerButtonMask(rawValue: 1 << 0)
    public static let middle = RFBPointerButtonMask(rawValue: 1 << 1)
    public static let right = RFBPointerButtonMask(rawValue: 1 << 2)
    public static let scrollUp = RFBPointerButtonMask(rawValue: 1 << 3)
    public static let scrollDown = RFBPointerButtonMask(rawValue: 1 << 4)
    public static let scrollLeft = RFBPointerButtonMask(rawValue: 1 << 5)
    public static let scrollRight = RFBPointerButtonMask(rawValue: 1 << 6)
}

/// Events emitted by `RFBClient`.
public enum RFBEvent: Sendable, Equatable {
    case stateChanged(RFBConnectionState)
    case framebufferResized(width: Int, height: Int)
    case framebufferUpdated(rects: [RFBRect])
    case clipboardUpdated(String)
    case bell
}

// MARK: - Big-Endian Data Helpers

extension Data {
    mutating func appendBigEndian(_ value: UInt16) {
        var big = value.bigEndian
        Swift.withUnsafeBytes(of: &big) { append(contentsOf: $0) }
    }

    mutating func appendBigEndian(_ value: UInt32) {
        var big = value.bigEndian
        Swift.withUnsafeBytes(of: &big) { append(contentsOf: $0) }
    }

    mutating func appendBigEndian(_ value: Int32) {
        var big = value.bigEndian
        Swift.withUnsafeBytes(of: &big) { append(contentsOf: $0) }
    }
}
