import Foundation
import NetworkExtension
import Darwin
import os.log

/// Full-tunnel on-device TLS guard running inside NEPacketTunnelProvider.
/// Every IPv4/IPv6 packet on the device is routed into the tunnel and processed by
/// FullTunnelEngine: TCP is transparently proxied in userspace and inspected at the
/// TLS ClientHello SNI stage (certificate chains verified against the exact destination IP,
/// bypassing libboringssl); UDP is NAT-relayed with QUIC/443 rejected with ICMP so HTTPS
/// falls back to inspectable TCP; DNS follows the active network's system resolver with
/// reply TTLs rewritten to zero so answers never leak across network switches.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = Logger(subsystem: CertGuardConstants.tunnelBundleID, category: "Tunnel")
    private let settingsQueue = DispatchQueue(label: "fun.suse.certguard.tunnel.settings")
    private var dnsOctet: UInt8 = 53
    private var engine: FullTunnelEngine?

    private static func makeSettings(dnsOctet: UInt8) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "198.18.0.1")

        let ipv4 = NEIPv4Settings(addresses: ["198.18.0.2"], subnetMasks: ["255.255.0.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        // Keep link-local discovery/multicast and broadcast off the tunnel.
        ipv4.excludedRoutes = [
            NEIPv4Route(destinationAddress: "224.0.0.0", subnetMask: "240.0.0.0"),
            NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "255.255.255.255", subnetMask: "255.255.255.255")
        ]
        settings.ipv4Settings = ipv4

        let ipv6 = NEIPv6Settings(addresses: ["fd00:198:18::2"], networkPrefixLengths: [64])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        ipv6.excludedRoutes = [
            NEIPv6Route(destinationAddress: "ff00::", networkPrefixLength: 8),
            NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: 10)
        ]
        settings.ipv6Settings = ipv6

        // Point the full-tunnel default resolver at a rotating virtual IP so iOS mDNSResponder
        // sends unscoped queries into the tunnel while physical-interface DNSServiceQueryRecord
        // calls bypass utun and use the active network's native system DNS.
        // Leave matchDomains nil so interface-scoped queries are not forced back into utun.
        let dns = NEDNSSettings(servers: ["198.18.0.\(dnsOctet)"])
        dns.matchDomains = nil
        settings.dnsSettings = dns
        settings.mtu = 1500

        return settings
    }

    private func rotateDNS() {
        settingsQueue.async { [weak self] in
            guard let self, self.engine != nil else { return }
            self.dnsOctet = self.dnsOctet >= 253 ? 53 : (self.dnsOctet + 1)
            let settings = Self.makeSettings(dnsOctet: self.dnsOctet)
            self.setTunnelNetworkSettings(settings) { _ in }
        }
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        logger.info("Starting CertGuard full tunnel...")

        let engine = FullTunnelEngine(packetFlow: packetFlow) { [weak self] in
            self?.rotateDNS()
        }
        self.engine = engine
        settingsQueue.sync { self.dnsOctet = 53 }

        let settings = Self.makeSettings(dnsOctet: 53)

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error {
                self?.logger.error("Failed to apply tunnel settings: \(error.localizedDescription)")
                self?.engine = nil
                completionHandler(error)
                return
            }

            let killSwitch = CertGuardStore.shared.loadPolicy().killSwitchEngaged
            CertGuardStore.shared.updateStatus { st in
                st.isRunning = true
                st.startedAt = Date()
                st.activeProxyPort = 0
                st.killSwitchEngaged = killSwitch
            }
            engine.start()
            self?.logger.info("CertGuard full tunnel started")
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        logger.info("Stopping CertGuard full tunnel (reason: \(reason.rawValue))")
        let engine = self.engine
        self.engine = nil
        let finish = {
            CertGuardStore.shared.updateStatus { st in
                st.isRunning = false
            }
            completionHandler()
        }
        if let engine {
            engine.stop(completion: finish)
        } else {
            finish()
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let cmd = String(data: messageData, encoding: .utf8) ?? ""
        switch cmd {
        case "reload_policy":
            engine?.reloadPolicy()
            completionHandler?(Data("ok".utf8))
        case "clear_cache":
            engine?.clearCache()
            completionHandler?(Data("ok".utf8))
        case "audit":
            // Run the active audit inside the extension so its outbound probe sockets bypass
            // the tunnel and still work while all device packets are being dropped.
            guard let engine else { completionHandler?(Data("[]".utf8)); return }
            engine.runAudit { results in
                let payloads = results.map { item in
                    AuditResultPayload(
                        host: item.host,
                        remoteIP: item.remoteIP,
                        tlsVersion: item.tlsVersion,
                        durationMs: item.durationMs,
                        isSafe: item.analysis.isSafe,
                        isInconclusive: item.analysis.isInconclusive,
                        threatKind: item.analysis.threatKind,
                        severity: item.analysis.severity,
                        summary: item.analysis.summary,
                        detail: item.analysis.detail,
                        certificates: item.analysis.certificates
                    )
                }
                let data = try? JSONEncoder().encode(payloads)
                completionHandler?(data)
            }
        default:
            let status = CertGuardStore.shared.loadStatus()
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            completionHandler?(try? encoder.encode(status))
        }
    }
}
