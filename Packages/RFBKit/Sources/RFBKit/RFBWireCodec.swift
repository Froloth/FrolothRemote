import Foundation

/// Pure wire encoders for RFB Client-to-Server messages (RFC 6143 §7.3, §7.5).
public enum RFBWireCodec: Sendable {
    public enum ClientMessageType: UInt8, Sendable {
        case setPixelFormat = 0
        case setEncodings = 2
        case framebufferUpdateRequest = 3
        case keyEvent = 4
        case pointerEvent = 5
        case clientCutText = 6
    }

    public enum ServerMessageType: UInt8, Sendable {
        case framebufferUpdate = 0
        case setColorMapEntries = 1
        case bell = 2
        case serverCutText = 3
    }

    /// `ClientInit` (RFC 6143 §7.3.1): 1 byte `shared-flag`.
    public static func encodeClientInit(shared: Bool) -> Data {
        Data([shared ? 1 : 0])
    }

    /// `SetPixelFormat` (RFC 6143 §7.5.1): 20 bytes total.
    public static func encodeSetPixelFormat(_ pixelFormat: RFBPixelFormat) -> Data {
        var data = Data(capacity: 20)
        data.append(ClientMessageType.setPixelFormat.rawValue)
        data.append(contentsOf: [0, 0, 0])
        data.append(pixelFormat.encode())
        return data
    }

    /// `SetEncodings` (RFC 6143 §7.5.2): 4 + 4*N bytes.
    public static func encodeSetEncodings(_ encodings: [RFBEncoding]) -> Data {
        var data = Data(capacity: 4 + encodings.count * 4)
        data.append(ClientMessageType.setEncodings.rawValue)
        data.append(0) // padding
        data.appendBigEndian(UInt16(encodings.count))
        for encoding in encodings {
            data.appendBigEndian(encoding.rawValue)
        }
        return data
    }

    /// `FramebufferUpdateRequest` (RFC 6143 §7.5.3): 10 bytes.
    public static func encodeFramebufferUpdateRequest(
        incremental: Bool,
        x: UInt16,
        y: UInt16,
        width: UInt16,
        height: UInt16
    ) -> Data {
        var data = Data(capacity: 10)
        data.append(ClientMessageType.framebufferUpdateRequest.rawValue)
        data.append(incremental ? 1 : 0)
        data.appendBigEndian(x)
        data.appendBigEndian(y)
        data.appendBigEndian(width)
        data.appendBigEndian(height)
        return data
    }

    /// `KeyEvent` (RFC 6143 §7.5.4): 8 bytes.
    public static func encodeKeyEvent(keySym: UInt32, down: Bool) -> Data {
        var data = Data(capacity: 8)
        data.append(ClientMessageType.keyEvent.rawValue)
        data.append(down ? 1 : 0)
        data.append(contentsOf: [0, 0])
        data.appendBigEndian(keySym)
        return data
    }

    /// `PointerEvent` (RFC 6143 §7.5.5): 6 bytes.
    public static func encodePointerEvent(buttons: RFBPointerButtonMask, x: UInt16, y: UInt16) -> Data {
        var data = Data(capacity: 6)
        data.append(ClientMessageType.pointerEvent.rawValue)
        data.append(buttons.rawValue)
        data.appendBigEndian(x)
        data.appendBigEndian(y)
        return data
    }

    /// `ClientCutText` (RFC 6143 §7.5.6): 8 + length bytes (ISO-8859-1 / Latin-1 per RFC 6143).
    public static func encodeClientCutText(_ text: String) -> Data {
        let normalized = text.replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
        let payload = normalized.data(using: .isoLatin1, allowLossyConversion: true) ?? Data()
        var data = Data(capacity: 8 + payload.count)
        data.append(ClientMessageType.clientCutText.rawValue)
        data.append(contentsOf: [0, 0, 0])
        data.appendBigEndian(UInt32(payload.count))
        data.append(payload)
        return data
    }
}
