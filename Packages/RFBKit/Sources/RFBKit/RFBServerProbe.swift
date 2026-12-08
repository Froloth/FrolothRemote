import Foundation

/// Result of a credential-free RFB handshake probe.
public struct RFBProbeResult: Sendable, Equatable, Codable {
    public let host: String
    public let port: UInt16
    public let protocolVersionMajor: Int
    public let protocolVersionMinor: Int
    /// Server banner without the trailing newline, e.g. `"RFB 003.889"`.
    public let protocolBanner: String
    public let offeredSecurityTypes: [UInt8]
    public let supportsAppleARD: Bool
    public let allowsWeakVNC: Bool
    public let allowsUnauthenticated: Bool
    public let isTailscaleHost: Bool
    public let latencyMilliseconds: Int

    public init(
        host: String,
        port: UInt16,
        protocolVersionMajor: Int,
        protocolVersionMinor: Int,
        protocolBanner: String,
        offeredSecurityTypes: [UInt8],
        supportsAppleARD: Bool,
        allowsWeakVNC: Bool,
        allowsUnauthenticated: Bool,
        isTailscaleHost: Bool,
        latencyMilliseconds: Int
    ) {
        self.host = host
        self.port = port
        self.protocolVersionMajor = protocolVersionMajor
        self.protocolVersionMinor = protocolVersionMinor
        self.protocolBanner = protocolBanner
        self.offeredSecurityTypes = offeredSecurityTypes
        self.supportsAppleARD = supportsAppleARD
        self.allowsWeakVNC = allowsWeakVNC
        self.allowsUnauthenticated = allowsUnauthenticated
        self.isTailscaleHost = isTailscaleHost
        self.latencyMilliseconds = latencyMilliseconds
    }
}

/// Probes an RFB server's protocol version and offered security types without authenticating.
///
/// The probe stops after reading the security-type list and closes the transport; no credentials
/// or security-type selection are ever sent.
public enum RFBServerProbe {
    public static func probe(
        host: String,
        port: UInt16 = 5900,
        timeoutSeconds: TimeInterval = 5
    ) async throws -> RFBProbeResult {
        let transport = NWConnectionTransport(host: host, port: port, connectTimeoutSeconds: timeoutSeconds)
        return try await withThrowingTaskGroup(of: RFBProbeResult.self) { group in
            group.addTask {
                try await probe(transport: transport, host: host, port: port)
            }
            group.addTask {
                try await Task.sleep(for: .seconds(timeoutSeconds))
                // Closing the transport unblocks any pending read in the probe task.
                await transport.close()
                throw RFBError.connectionTimeout
            }
            defer { group.cancelAll() }
            guard let first = try await group.next() else {
                throw RFBError.connectionClosed
            }
            return first
        }
    }

    public static func probe(
        transport: any RFBTransport,
        host: String,
        port: UInt16 = 5900
    ) async throws -> RFBProbeResult {
        let stream = RFBBufferedStream(transport: transport)
        let clock = ContinuousClock()
        let start = clock.now

        do {
            try await stream.connect()

            let bannerData = try await stream.readExactly(12)
            let version = try RFBProtocolVersion.parse(bannerData)
            guard version.major == 3 && version.minor >= 8 else {
                throw RFBError.unsupportedProtocolVersion(major: version.major, minor: version.minor)
            }
            try await stream.write(RFBProtocolVersion.v3_8.wireData)

            let count = Int(try await stream.readUInt8())
            if count == 0 {
                let reason = try await stream.readRFBString()
                throw RFBError.serverRejected(reason)
            }
            let offered = Array(try await stream.readExactly(count))

            let elapsed = start.duration(to: clock.now)
            let (seconds, attoseconds) = elapsed.components
            let latency = Int(seconds * 1_000 + attoseconds / 1_000_000_000_000_000)

            let banner = String(data: bannerData, encoding: .ascii)?
                .trimmingCharacters(in: .newlines) ?? ""
            await stream.close()
            return RFBProbeResult(
                host: host,
                port: port,
                protocolVersionMajor: version.major,
                protocolVersionMinor: version.minor,
                protocolBanner: banner,
                offeredSecurityTypes: offered,
                supportsAppleARD: offered.contains(RFBSecurityType.appleDH.rawValue),
                allowsWeakVNC: offered.contains(RFBSecurityType.vncAuthentication.rawValue),
                allowsUnauthenticated: offered.contains(RFBSecurityType.none.rawValue),
                isTailscaleHost: RFBTrustPolicy.isTailscaleAddress(host),
                latencyMilliseconds: latency
            )
        } catch {
            await stream.close()
            throw error
        }
    }
}
