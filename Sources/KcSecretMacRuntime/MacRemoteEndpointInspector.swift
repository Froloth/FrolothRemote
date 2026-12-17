#if os(macOS)
import Darwin
import Foundation
import KcSecretDomain

/// Inspects local Tailscale addresses, hostname, username, and macOS Screen Sharing (RFB port 5900)
/// availability without shelling out or prompting for privileges.
public enum MacRemoteEndpointInspector {
    public static func inspect(
        swiftailIPs: [String] = [],
        swiftailFQDN: String? = nil,
        rfbPort: UInt16 = RemoteHostProfile.defaultPort,
        now: Date = Date()
    ) -> RemoteEndpointMetadata {
        let port = rfbPort == 0 ? RemoteHostProfile.defaultPort : rfbPort
        let tailscaleIPs = mergeTailscaleIPs(swiftailIPs: swiftailIPs, systemIPs: discoverTailscaleIPs())
        let rawHostName = ProcessInfo.processInfo.hostName.trimmingCharacters(in: .whitespacesAndNewlines)
        let localHostName: String? = rawHostName.isEmpty ? nil : rawHostName
        let magicDNS = swiftailFQDN?.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanUser = NSUserName().trimmingCharacters(in: .whitespacesAndNewlines)

        return RemoteEndpointMetadata(
            deviceClass: "mac",
            tailscaleIPs: tailscaleIPs,
            magicDNSName: (magicDNS?.isEmpty == false) ? magicDNS : nil,
            localHostName: localHostName,
            rfbPort: port,
            macUsername: cleanUser.isEmpty ? nil : cleanUser,
            screenSharingEnabled: isLocalRFBPortListening(port: port),
            updatedAt: now
        )
    }

    /// Prioritizes in-process Swiftail addresses ahead of OS `Tailscale.app` interface addresses so
    /// paired iOS/iPadOS devices automatically dial the Mac's built-in Swiftail forwarder even when
    /// system Tailscale is stopped.
    public static func mergeTailscaleIPs(swiftailIPs: [String], systemIPs: [String]) -> [String] {
        var ipv4: [String] = []
        var ipv6: [String] = []
        var seen: Set<String> = []

        func appendValidated(_ rawList: [String]) {
            var v4Bucket: [String] = []
            var v6Bucket: [String] = []
            for raw in rawList {
                let ip = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                guard !ip.isEmpty, RemoteHostAddressClassifier.isTailscaleHost(ip), seen.insert(ip).inserted else {
                    continue
                }
                var v4 = in_addr()
                var v6 = in6_addr()
                if inet_pton(AF_INET, ip, &v4) == 1 {
                    v4Bucket.append(ip)
                } else if inet_pton(AF_INET6, ip, &v6) == 1 {
                    v6Bucket.append(ip)
                }
            }
            ipv4.append(contentsOf: v4Bucket.sorted())
            ipv6.append(contentsOf: v6Bucket.sorted())
        }

        appendValidated(swiftailIPs)
        appendValidated(systemIPs)
        return ipv4 + ipv6
    }

    public static func discoverTailscaleIPs() -> [String] {
        var firstAddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&firstAddr) == 0, let firstAddr else { return [] }
        defer { freeifaddrs(firstAddr) }

        var ipv4: [String] = []
        var ipv6: [String] = []
        var seen: Set<String> = []

        var cursor: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }
            let flags = current.pointee.ifa_flags
            guard (flags & UInt32(IFF_UP)) != 0,
                  (flags & UInt32(IFF_LOOPBACK)) == 0,
                  let sa = current.pointee.ifa_addr
            else {
                continue
            }

            let family = sa.pointee.sa_family
            if family == UInt8(AF_INET) {
                var addr = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                    let ip = String(decoding: buf.prefix { $0 != 0 }.map(UInt8.init), as: UTF8.self)
                    if RemoteHostAddressClassifier.isTailscaleHost(ip), seen.insert(ip).inserted {
                        ipv4.append(ip)
                    }
                }
            } else if family == UInt8(AF_INET6) {
                var addr = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
                var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                if inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                    let ip = String(decoding: buf.prefix { $0 != 0 }.map(UInt8.init), as: UTF8.self)
                    if RemoteHostAddressClassifier.isTailscaleHost(ip), seen.insert(ip).inserted {
                        ipv6.append(ip)
                    }
                }
            }
        }

        return ipv4.sorted() + ipv6.sorted()
    }

    public static func isLocalRFBPortListening(
        port: UInt16 = RemoteHostProfile.defaultPort,
        timeoutMilliseconds: Int32 = 250
    ) -> Bool {
        probeIPv4Loopback(port: port, timeoutMilliseconds: timeoutMilliseconds)
            || probeIPv6Loopback(port: port, timeoutMilliseconds: timeoutMilliseconds)
    }

    private static func probeIPv4Loopback(port: UInt16, timeoutMilliseconds: Int32) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        return probeSocket(fd: fd, timeoutMilliseconds: timeoutMilliseconds) {
            withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
    }

    private static func probeIPv6Loopback(port: UInt16, timeoutMilliseconds: Int32) -> Bool {
        let fd = socket(AF_INET6, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }

        var addr = sockaddr_in6()
        addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        addr.sin6_family = sa_family_t(AF_INET6)
        addr.sin6_port = port.bigEndian
        addr.sin6_addr = in6addr_loopback

        return probeSocket(fd: fd, timeoutMilliseconds: timeoutMilliseconds) {
            withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
        }
    }

    private static func probeSocket(
        fd: Int32,
        timeoutMilliseconds: Int32,
        connectCall: () -> Int32
    ) -> Bool {
        let existingFlags = fcntl(fd, F_GETFL, 0)
        guard existingFlags >= 0, fcntl(fd, F_SETFL, existingFlags | O_NONBLOCK) == 0 else {
            return false
        }

        if connectCall() == 0 {
            return true
        }
        guard errno == EINPROGRESS else {
            return false
        }

        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let pollResult = Darwin.poll(&pfd, 1, timeoutMilliseconds)
        guard pollResult > 0 else {
            return false
        }

        var socketError: Int32 = 0
        var errorLen = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &errorLen) == 0 else {
            return false
        }
        return socketError == 0
    }
}
#endif
