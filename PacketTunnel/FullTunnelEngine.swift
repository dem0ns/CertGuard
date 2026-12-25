import Foundation
import Network
import NetworkExtension
import UserNotifications
import Darwin
import dnssd
import os.log

// MARK: - Protocol Constants & Helpers

private let kTCPFin: UInt8 = 0x01
private let kTCPSyn: UInt8 = 0x02
private let kTCPRst: UInt8 = 0x04
private let kTCPPsh: UInt8 = 0x08
private let kTCPAck: UInt8 = 0x10

private let kOurMSS: UInt16 = 1360

private struct FlowKey: Hashable {
    let family: UInt8
    let proto: UInt8
    let srcAddr: [UInt8]
    let srcPort: UInt16
    let dstAddr: [UInt8]
    let dstPort: UInt16
}

private func readBE16(_ bytes: [UInt8], _ offset: Int) -> UInt16 {
    (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
}

private func readBE32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
    (UInt32(bytes[offset]) << 24)
        | (UInt32(bytes[offset + 1]) << 16)
        | (UInt32(bytes[offset + 2]) << 8)
        | UInt32(bytes[offset + 3])
}

private func appendBE16(_ data: inout Data, _ value: UInt16) {
    data.append(UInt8((value >> 8) & 0xFF))
    data.append(UInt8(value & 0xFF))
}

private func appendBE32(_ data: inout Data, _ value: UInt32) {
    data.append(UInt8((value >> 24) & 0xFF))
    data.append(UInt8((value >> 16) & 0xFF))
    data.append(UInt8((value >> 8) & 0xFF))
    data.append(UInt8(value & 0xFF))
}

private func seqLess(_ a: UInt32, _ b: UInt32) -> Bool {
    Int32(bitPattern: a &- b) < 0
}

private func seqLessEqual(_ a: UInt32, _ b: UInt32) -> Bool {
    Int32(bitPattern: a &- b) <= 0
}

private func onesComplementChecksum(_ chunks: [Data]) -> UInt16 {
    var sum: UInt32 = 0
    var carryHigh: UInt8?
    for chunk in chunks {
        for byte in chunk {
            if let high = carryHigh {
                sum &+= (UInt32(high) << 8) | UInt32(byte)
                carryHigh = nil
            } else {
                carryHigh = byte
            }
        }
    }
    if let high = carryHigh {
        sum &+= UInt32(high) << 8
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) &+ (sum >> 16)
    }
    return ~UInt16(sum & 0xFFFF)
}

private func ipv4String(_ bytes: [UInt8]) -> String {
    bytes.map { String($0) }.joined(separator: ".")
}

private func ipv6String(_ bytes: [UInt8]) -> String {
    var addr = in6_addr()
    bytes.withUnsafeBytes { raw in
        if let base = raw.baseAddress {
            memcpy(&addr, base, min(bytes.count, 16))
        }
    }
    var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
    _ = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: CChar.self, capacity: 16) {
            inet_ntop(AF_INET6, $0, &buf, socklen_t(INET6_ADDRSTRLEN))
        }
    }
    return String(cString: buf)
}

private func addressString(family: UInt8, bytes: [UInt8]) -> String {
    family == 6 ? ipv6String(bytes) : ipv4String(bytes)
}

// MARK: - Flow State

private final class TCPFlow {
    enum InspectionState {
        case awaitingData
        case verifying
        case passiveTLS12
        case allowed
        case blocked
    }

    struct UnackedSegment {
        let seq: UInt32
        let payload: Data
        let flags: UInt8
        var sentAt: Date
        var retries: Int
    }

    struct OOOSegment {
        var data: Data
        var fin: Bool
    }

    let key: FlowKey
    let family: UInt8
    let srcAddr: [UInt8]
    let srcPort: UInt16
    let dstAddr: [UInt8]
    let dstPort: UInt16

    var isSynReceived = true
    var clientNextSeq: UInt32 = 0
    var serverISN: UInt32 = 0
    var serverNextSeq: UInt32 = 0
    var serverUna: UInt32 = 0
    var clientWindow: UInt16 = 65535
    var clientMSS: Int = Int(kOurMSS)
    var clientFinReceived = false
    var finSent = false
    var finAcked = false
    var upstreamEOF = false

    var outboundFD: Int32 = -1
    var synAckSent = false
    var connectStartedAt: Date?
    var outboundConnecting = false
    var outboundConnected = false
    var outboundConnectStarted = false
    var outboundConnectFailed = false
    var connectSource: DispatchSourceWrite?
    var readSource: DispatchSourceRead?
    var readSourceSuspended = false
    var writeSource: DispatchSourceWrite?

    var pendingWrite = Data()
    var pendingRead = Data()
    var handshakeBuffer = Data()
    var ooo: [UInt32: OOOSegment] = [:]
    var unacked: [UnackedSegment] = []

    var inspectionState: InspectionState = .awaitingData
    var sniHost: String?
    var streamResponseDuringVerification = false
    var passiveRecordBuffer = Data()
    var passiveHandshakeBuffer = Data()
    var passiveParseStopped = false
    var lastAdvertisedWindow: UInt16 = 65535

    var lastActivity = Date()
    var retryInterval: TimeInterval = 0.5
    var closed = false

    init(key: FlowKey, family: UInt8, srcAddr: [UInt8], srcPort: UInt16, dstAddr: [UInt8], dstPort: UInt16) {
        self.key = key
        self.family = family
        self.srcAddr = srcAddr
        self.srcPort = srcPort
        self.dstAddr = dstAddr
        self.dstPort = dstPort
    }
}

private final class UDPFlow {
    let key: FlowKey
    let family: UInt8
    let srcAddr: [UInt8]
    let srcPort: UInt16
    let dstAddr: [UInt8]
    let dstPort: UInt16
    var outboundFD: Int32 = -1
    var readSource: DispatchSourceRead?
    var lastActivity = Date()
    var closed = false

    init(key: FlowKey, family: UInt8, srcAddr: [UInt8], srcPort: UInt16, dstAddr: [UInt8], dstPort: UInt16) {
        self.key = key
        self.family = family
        self.srcAddr = srcAddr
        self.srcPort = srcPort
        self.dstAddr = dstAddr
        self.dstPort = dstPort
    }
}

private final class SystemDNSQuery {
    weak var engine: FullTunnelEngine?
    let family: UInt8
    let srcAddr: [UInt8]
    let srcPort: UInt16
    let dstAddr: [UInt8]
    let dstPort: UInt16
    let queryData: Data
    let qtype: UInt16
    var sdRef: DNSServiceRef?
    var answers: [DNSMessage.AnswerRecord] = []
    var timeoutWork: DispatchWorkItem?
    var finished = false

    init(
        engine: FullTunnelEngine,
        family: UInt8,
        srcAddr: [UInt8],
        srcPort: UInt16,
        dstAddr: [UInt8],
        dstPort: UInt16,
        queryData: Data,
        qtype: UInt16
    ) {
        self.engine = engine
        self.family = family
        self.srcAddr = srcAddr
        self.srcPort = srcPort
        self.dstAddr = dstAddr
        self.dstPort = dstPort
        self.queryData = queryData
        self.qtype = qtype
    }
}

// MARK: - Full Tunnel Engine (Userspace TCP/UDP Transparent Proxy)

/// Routes every IP packet on the device through the tunnel and forwards it in userspace:
/// - UDP is NAT-relayed (QUIC/443 is rejected with ICMP Port Unreachable to fall back to TCP).
/// - System DNS uses the active network's native resolver; UDP DNS reply TTLs (including
///   negative SOA TTLs) are rewritten to zero so cached answers never cross networks.
/// - TCP is terminated locally (minimal userspace TCP proxy), inspected after parsing the TLS
///   ClientHello SNI, verified with a raw TLS probe against the exact destination IP, and only
///   then bridged to an outbound socket.
/// Mutable engine state is confined to `queue`; asynchronous probes deliver their
/// immutable snapshots back to that queue before touching any engine state.
final class FullTunnelEngine: @unchecked Sendable {
    private let logger = Logger(subsystem: CertGuardConstants.tunnelBundleID, category: "TunnelEngine")
    private let queue = DispatchQueue(label: "fun.suse.certguard.tunnel.engine", qos: .userInitiated)
    private let packetFlow: NEPacketTunnelFlow
    private lazy var verifier = HostVerifier(engineQueue: queue)

    private var running = false
    private var timer: DispatchSourceTimer?
    private var pathMonitor: NWPathMonitor?
    private let pathMonitorQueue = DispatchQueue(label: "fun.suse.certguard.tunnel.path", qos: .utility)
    private let onNetworkChanged: (() -> Void)?
    private var lastPathSignature = ""
    private var primaryTransport = ""
    private var preferredInterfaceName = ""
    private var activeInterfaceIndex: UInt32 = 0
    private var lastNetworkSignature = ""
    private var hasPhysicalIPv6 = false
    private var pendingRecoveryNotification = false
    private var networkEpoch: UInt64 = 0
    private var pathSatisfied = false
    private var switchProbe: Task<Void, Never>?
    private var policy: GuardPolicy = CertGuardStore.shared.loadPolicy()
    private var ipID: UInt16 = 1

    private var tcpFlows: [FlowKey: TCPFlow] = [:]
    private var udpFlows: [FlowKey: UDPFlow] = [:]
    private var dnsQueries: [ObjectIdentifier: SystemDNSQuery] = [:]

    private let maxTCPFlows = 1500
    private let maxUDPFlows = 800
    private let maxDNSQueries = 256
    private let clientTCPIdleTimeout: TimeInterval = 180
    private let clientUDPIdleTimeout: TimeInterval = 60

    init(packetFlow: NEPacketTunnelFlow, onNetworkChanged: (() -> Void)? = nil) {
        self.packetFlow = packetFlow
        self.onNetworkChanged = onNetworkChanged
    }

    // MARK: Lifecycle

    func start() {
        queue.async { [weak self] in
            guard let self else { return }
            self.verifier.onThreatDetected = { [weak self] event, host in
                self?.handleThreatDetected(event, host: host)
            }
            self.verifier.onKillSwitch = { [weak self] in
                self?.engageNetworkHalt()
            }
            self.running = true
            self.policy = CertGuardStore.shared.loadPolicy()
            self.verifier.isCurrentNetwork = { [weak self] in self?.isCurrentNetwork ?? false }
            self.startPathMonitorOnQueue()
            let initial = self.currentNetworkState()
            self.hasPhysicalIPv6 = initial.hasIPv6
            self.activeInterfaceIndex = initial.interfaceIndex

            let timer = DispatchSource.makeTimerSource(queue: self.queue)
            timer.schedule(deadline: .now() + .milliseconds(200), repeating: .milliseconds(200))
            timer.setEventHandler { [weak self] in self?.tick() }
            timer.resume()
            self.timer = timer

            self.readPackets()
        }
    }

    func stop(completion: @escaping () -> Void) {
        queue.async { [self] in
            self.running = false
            self.switchProbe?.cancel()
            self.verifier.networkChanged()
            self.timer?.cancel()
            self.timer = nil
            self.pathMonitor?.cancel()
            self.pathMonitor = nil

            self.cancelAllDNSQueries()
            for flow in Array(self.tcpFlows.values) {
                self.closeTCPFlow(flow, sendRST: false)
            }
            for flow in Array(self.udpFlows.values) {
                self.closeUDPFlow(flow)
            }
            self.tcpFlows.removeAll()
            self.udpFlows.removeAll()
            completion()
        }
    }

    func reloadPolicy() {
        queue.async { [weak self] in
            guard let self else { return }
            let loaded = CertGuardStore.shared.loadPolicy()
            self.policy = loaded
            self.verifier.clearCache()
            if loaded.killSwitchEngaged {
                self.pendingRecoveryNotification = false
                self.terminateAllFlows(excludingAllowlisted: false)
                self.reconcileHalt()
            }
        }
    }

    private func engageNetworkHalt() {
        // Enforce in memory even if the shared container is temporarily unavailable.
        policy.killSwitchEngaged = true
        policy.haltNetworkSignature = lastNetworkSignature
        policy = CertGuardStore.shared.updatePolicy(fallback: policy) {
            $0.killSwitchEngaged = true
            $0.haltNetworkSignature = lastNetworkSignature
        }
        CertGuardStore.shared.updateStatus { $0.killSwitchEngaged = true }
        pendingRecoveryNotification = false
        terminateAllFlows(excludingAllowlisted: false)
    }

    func clearCache() {
        queue.async { [weak self] in self?.verifier.clearCache() }
    }

    func runAudit(completion: @escaping ([NetworkAuditTargetResult]) -> Void) {
        queue.async {
            guard self.isCurrentNetwork else { completion([]); return }
            let epoch = self.networkEpoch
            let snapshot = self.policy
            Task {
                let results = await NetworkAuditEngine.runAudit(policy: snapshot, recordEvents: false)
                self.queue.async {
                    guard epoch == self.networkEpoch, self.isCurrentNetwork else {
                        completion([])
                        return
                    }
                    if results.contains(where: {
                        !$0.analysis.isSafe && !$0.analysis.isInconclusive &&
                            $0.analysis.threatKind?.isCVE2026114015 == true
                    }) {
                        self.engageNetworkHalt()
                    }
                    NetworkAuditEngine.recordEvents(for: results)
                    completion(results)
                }
            }
        }
    }

    // MARK: Network Path Changes

    private func startPathMonitorOnQueue() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let signature = Self.pathSignature(path)
            let transportKind = Self.primaryTransportKind(path)
            let ifaceName = path.availableInterfaces.first(where: {
                $0.type == .wifi || $0.type == .wiredEthernet || $0.type == .cellular
            })?.name ?? ""
            self.queue.async {
                guard self.running else { return }
                let changed = self.primaryTransport != transportKind || self.lastPathSignature != signature
                self.lastPathSignature = signature
                self.primaryTransport = transportKind
                self.preferredInterfaceName = ifaceName
                self.pathSatisfied = path.status == .satisfied
                self.handleNetworkChange(pathChanged: changed)
            }
        }
        monitor.start(queue: pathMonitorQueue)
        pathMonitor = monitor
    }

    private var isCurrentNetwork: Bool {
        running && pathSatisfied && !lastNetworkSignature.isEmpty &&
            currentNetworkSignature() == lastNetworkSignature
    }

    // Never move a halt to a new network on policy reload. A detach or missing
    // address invalidates outstanding work but cannot itself release a halt.
    private func reconcileHalt() {
        guard policy.killSwitchEngaged, isCurrentNetwork else { return }
        policy = CertGuardStore.shared.updatePolicy(fallback: policy) {
            $0.reconcileHalt(on: lastNetworkSignature)
        }
        if !policy.killSwitchEngaged {
            CertGuardStore.shared.updateStatus { $0.killSwitchEngaged = false }
            pendingRecoveryNotification = true
        }
    }

    private func handleNetworkChange(pathChanged: Bool = false) {
        let state = pathSatisfied ? currentNetworkState() : (signature: "", hasIPv6: false, interfaceIndex: UInt32(0))
        let signature = state.signature
        let changed = signature != lastNetworkSignature || state.hasIPv6 != hasPhysicalIPv6 || state.interfaceIndex != activeInterfaceIndex
        guard changed || pathChanged else { return }
        lastNetworkSignature = signature
        hasPhysicalIPv6 = state.hasIPv6
        activeInterfaceIndex = state.interfaceIndex
        networkEpoch &+= 1
        switchProbe?.cancel()
        verifier.networkChanged()
        cancelAllDNSQueries()
        terminateAllFlows(excludingAllowlisted: false)
        if changed && !signature.isEmpty {
            onNetworkChanged?()
        }
        guard !signature.isEmpty else { return }
        reconcileHalt()
        probeAppleOnNetworkSwitch()
    }

    private func probeAppleOnNetworkSwitch() {
        let epoch = networkEpoch
        let snapshot = policy
        switchProbe = Task.detached { [weak self] in
            let hosts = ["www.apple.com", "amp-api-edge.apps.apple.com"]
            var detected: (host: String, probe: RawTLSProbeResult, analysis: ChainAnalysisResult)?
            for host in hosts {
                guard !Task.isCancelled else { return }
                let probe = TLSHandshakeInspector.probeRawCertificates(host: host, port: 443, timeoutSeconds: 4)
                let analysis = TLSHandshakeInspector.analyze(probe: probe, policy: snapshot)
                if !analysis.isSafe, !analysis.isInconclusive, analysis.threatKind?.isCVE2026114015 == true {
                    detected = (host, probe, analysis)
                    break
                }
            }
            guard let self, let detected, !Task.isCancelled else { return }
            self.queue.async {
                guard self.networkEpoch == epoch, self.isCurrentNetwork else { return }
                let kind = detected.analysis.threatKind ?? .untrustedCertificate
                guard kind.isCVE2026114015 else { return }
                self.logger.info("probeAppleOnNetworkSwitch detected host=\(detected.host, privacy: .public) kind=\(kind.rawValue, privacy: .public)")
                // The app-side audit may have engaged the halt a moment earlier on the same
                // network. Re-affirm it (with this network's signature) and STILL make sure
                // the user gets the notification + Live Activity — never return early here.
                let alreadyHalted = self.policy.killSwitchEngaged
                self.engageNetworkHalt()

                let now = Date()
                let status = CertGuardStore.shared.loadStatus()
                let recentSameAttack = alreadyHalted
                    && status.lastThreatHost == detected.host
                    && (status.lastThreatTime.map { now.timeIntervalSince($0) < 10 } ?? false)
                if !recentSameAttack {
                    CertGuardStore.shared.updateStatus { status in
                        status.blockedAttacks += 1
                        status.lastThreatHost = detected.host
                        status.lastThreatTime = now
                        status.killSwitchEngaged = true
                    }
                    let event = SecurityEvent(
                        id: UUID(),
                        timestamp: now,
                        host: detected.host,
                        port: 443,
                        remoteIP: detected.probe.remoteIP,
                        tlsVersion: detected.probe.tlsVersion,
                        threatKind: kind,
                        severity: detected.analysis.severity,
                        action: .killSwitchTriggered,
                        summary: detected.analysis.summary,
                        detail: detected.analysis.detail,
                        certificates: detected.analysis.certificates
                    )
                    CertGuardStore.shared.appendEvent(event)
                }
                let event = SecurityEvent(
                    id: recentSameAttack
                        ? (CertGuardStore.shared.loadEvents().first(where: { $0.host == detected.host && $0.threatKind == kind })?.id ?? UUID())
                        : UUID(),
                    timestamp: now,
                    host: detected.host,
                    port: 443,
                    remoteIP: detected.probe.remoteIP,
                    tlsVersion: detected.probe.tlsVersion,
                    threatKind: kind,
                    severity: detected.analysis.severity,
                    action: .killSwitchTriggered,
                    summary: detected.analysis.summary,
                    detail: detected.analysis.detail,
                    certificates: detected.analysis.certificates
                )
                #if os(iOS)
                let blockedCount = CertGuardStore.shared.loadStatus().blockedAttacks
                ThreatActivityController.raise(for: event, blockedCount: blockedCount, networkHalted: true)
                if self.policy.notifyOnThreat { ThreatNotification.post(event) }
                #endif
                self.logger.info("probeAppleOnNetworkSwitch engaged kill switch; notification + activity raised")
            }
        }
    }

    private func notifyNetworkRestoredIfNeeded() {
        guard pendingRecoveryNotification else { return }
        // A fresh halt may have been engaged in the meantime (e.g. the switch probe detected
        // an attack): never let a stale "network restored" tear down the new threat state.
        if CertGuardStore.shared.loadPolicy().killSwitchEngaged {
            pendingRecoveryNotification = false
            return
        }
        pendingRecoveryNotification = false
        #if os(iOS)
        let content = UNMutableNotificationContent()
        content.title = CertGuardLocalization.string("notification.network.restored.title", comment: "")
        content.body = CertGuardLocalization.string("notification.network.restored.body", comment: "")
        content.sound = .default
        content.interruptionLevel = .active
        let request = UNNotificationRequest(
            identifier: "certguard-network-restored-\(UUID().uuidString)",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request)
        ThreatActivityController.updateRestoredAndEnd(after: 3)
        #endif
    }

    /// Snapshot of active physical interface addresses, used to detect Wi-Fi switches even
    /// when NWPathMonitor reports the same interface type/name.
    private func currentNetworkSignature() -> String {
        currentNetworkState().signature
    }

    private func currentNetworkState() -> (signature: String, hasIPv6: Bool, interfaceIndex: UInt32) {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return ("", false, 0) }
        defer { freeifaddrs(first) }
        var parts = Set<String>()
        var uplinkNames = Set<String>()
        var hasGlobalIPv6 = false
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let current = ptr {
            let flags = current.pointee.ifa_flags
            if (flags & UInt32(IFF_UP)) != 0,
               (flags & UInt32(IFF_LOOPBACK)) == 0,
               let addr = current.pointee.ifa_addr {
                let family = Int32(addr.pointee.sa_family)
                let name = String(cString: current.pointee.ifa_name)
                // Only the ACTIVE physical uplink: when Wi-Fi is primary, ignore cellular
                // pdp_ip* churn; when cellular is primary, ignore Wi-Fi. Also ignore utun,
                // awdl and link-local so their updates never look like a network switch.
                let isUplink: Bool
                switch primaryTransport {
                case "wifi", "wired": isUplink = name.hasPrefix("en")
                case "cellular": isUplink = name.hasPrefix("pdp_ip")
                default: isUplink = name.hasPrefix("en") || name.hasPrefix("pdp_ip")
                }
                if isUplink && (family == AF_INET || family == AF_INET6) {
                    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    let len = socklen_t(addr.pointee.sa_len)
                    if getnameinfo(addr, len, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                        let ip = String(cString: host).lowercased()
                        if family == AF_INET {
                            if !ip.hasPrefix("169.254.") && ip != "0.0.0.0" {
                                parts.insert("\(name)|4|\(ip)")
                                uplinkNames.insert(name)
                            }
                        } else {
                            // Read the binary /64; textual "::" compression skips zero groups.
                            // Count only global unicast IPv6 (2000::/3) as internet-routable so
                            // local-only ULA (fc00::/7) never triggers unreachable AAAA fallbacks.
                            var address = UnsafeRawPointer(addr).assumingMemoryBound(to: sockaddr_in6.self).pointee.sin6_addr
                            let bytes = withUnsafeBytes(of: &address) { Array($0.prefix(8)) }
                            if (bytes[0] & 0xE0) == 0x20 {
                                hasGlobalIPv6 = true
                                uplinkNames.insert(name)
                                let prefix = stride(from: 0, to: 8, by: 2).map {
                                    String(Int(bytes[$0]) * 256 + Int(bytes[$0 + 1]), radix: 16)
                                }.joined(separator: ":")
                                parts.insert("\(name)|6|\(prefix)")
                            }
                        }
                    }
                }
            }
            ptr = current.pointee.ifa_next
        }
        var ifaceIndex: UInt32 = 0
        if !preferredInterfaceName.isEmpty && uplinkNames.contains(preferredInterfaceName) {
            ifaceIndex = if_nametoindex(preferredInterfaceName)
        }
        if ifaceIndex == 0 {
            for name in uplinkNames.sorted() {
                let idx = if_nametoindex(name)
                if idx != 0 {
                    ifaceIndex = idx
                    break
                }
            }
        }
        return (parts.sorted().joined(separator: ","), hasGlobalIPv6, ifaceIndex)
    }

    private static func primaryTransportKind(_ path: Network.NWPath) -> String {
        if path.usesInterfaceType(.wifi) { return "wifi" }
        if path.usesInterfaceType(.wiredEthernet) { return "wired" }
        if path.usesInterfaceType(.cellular) { return "cellular" }
        return "other"
    }

    private static func pathSignature(_ path: Network.NWPath) -> String {
        // A secondary cellular interface appearing under Wi-Fi must not interrupt TLS.
        let gateways = path.gateways.map { String(describing: $0) }.sorted().joined(separator: ",")
        return "\(path.status)|\(gateways)"
    }

    // MARK: Packet Reading / Writing

    private func readPackets() {
        guard running else { return }
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            self.queue.async {
                guard self.running else { return }
                for (index, packet) in packets.enumerated() {
                    let family: UInt8 = protocols[index].int32Value == AF_INET6 ? 6 : 4
                    self.handlePacket(packet, family: family)
                }
                self.readPackets()
            }
        }
    }

    private func writePacket(_ packet: Data, family: UInt8) {
        let proto = NSNumber(value: family == 6 ? AF_INET6 : AF_INET)
        packetFlow.writePackets([packet], withProtocols: [proto])
    }

    private func handlePacket(_ packet: Data, family: UInt8) {
        let bytes = [UInt8](packet)
        guard !bytes.isEmpty else { return }
        let version = bytes[0] >> 4
        guard version == 4 || version == 6 else { return }

        if version == 4 {
            guard bytes.count >= 20 else { return }
            let ihl = Int(bytes[0] & 0x0F) * 4
            guard ihl >= 20, bytes.count >= ihl else { return }
            let totalLength = Int(readBE16(bytes, 2))
            let end = min(bytes.count, max(ihl, totalLength))
            guard end >= ihl else { return }
            let proto = bytes[9]
            let srcAddr = Array(bytes[12..<16])
            let dstAddr = Array(bytes[16..<20])
            let payload = Data(bytes[ihl..<end])
            if policy.killSwitchEngaged {
                rejectPacketFast(family: 4, proto: proto, srcAddr: srcAddr, dstAddr: dstAddr, payload: payload, raw: bytes, headerLen: ihl)
                return
            }
            dispatchTransport(family: 4, proto: proto, srcAddr: srcAddr, dstAddr: dstAddr, payload: payload, raw: bytes, headerLen: ihl)
        } else {
            guard bytes.count >= 40 else { return }
            let payloadLength = Int(readBE16(bytes, 4))
            let nextHeader = bytes[6]
            let end = min(bytes.count, 40 + payloadLength)
            guard nextHeader == 6 || nextHeader == 17 else { return }
            let srcAddr = Array(bytes[8..<24])
            let dstAddr = Array(bytes[24..<40])
            let payload = Data(bytes[40..<max(40, end)])
            if policy.killSwitchEngaged {
                rejectPacketFast(family: 6, proto: nextHeader, srcAddr: srcAddr, dstAddr: dstAddr, payload: payload, raw: bytes, headerLen: 40)
                return
            }
            dispatchTransport(family: 6, proto: nextHeader, srcAddr: srcAddr, dstAddr: dstAddr, payload: payload, raw: bytes, headerLen: 40)
        }
    }

    /// Kill switch fail-fast: instead of silently dropping packets (which makes apps spin
    /// until their timeouts), answer TCP with RST and UDP with ICMP port unreachable so
    /// clients report "network unreachable" immediately.
    private func rejectPacketFast(family: UInt8, proto: UInt8, srcAddr: [UInt8], dstAddr: [UInt8], payload: Data, raw: [UInt8], headerLen: Int) {
        if proto == 6 {
            let seg = [UInt8](payload)
            guard seg.count >= 20 else { return }
            let srcPort = readBE16(seg, 0)
            let dstPort = readBE16(seg, 2)
            let seq = readBE32(seg, 4)
            let ackNum = readBE32(seg, 8)
            let dataOffset = Int(seg[12] >> 4) * 4
            let flags = seg[13]
            guard dataOffset >= 20, dataOffset <= seg.count, (flags & kTCPRst) == 0 else { return }
            let segLen = UInt32(seg.count - dataOffset) + (((flags & kTCPSyn) != 0 || (flags & kTCPFin) != 0) ? 1 : 0)
            if (flags & kTCPAck) != 0 {
                sendRawRST(family: family, srcAddr: dstAddr, srcPort: dstPort, dstAddr: srcAddr, dstPort: srcPort, seq: ackNum, ack: 0)
            } else {
                sendRawRST(family: family, srcAddr: dstAddr, srcPort: dstPort, dstAddr: srcAddr, dstPort: srcPort, seq: 0, ack: seq &+ segLen)
            }
        } else if proto == 17 {
            // Also reject UDP DNS at the transport layer. A synthetic DNS
            // error can keep a host unreachable after the halt is lifted.
            let quoteLen = min(raw.count, headerLen + 8)
            let quote = Data(raw.prefix(quoteLen))
            if family == 4 {
                var icmp = Data([3, 3, 0, 0, 0, 0, 0, 0]) // type 3 code 3 port unreachable
                icmp.append(quote)
                let sum = onesComplementChecksum([icmp])
                icmp[2] = UInt8(sum >> 8)
                icmp[3] = UInt8(sum & 0xFF)
                let packet = buildIPPacket(family: 4, srcAddr: dstAddr, dstAddr: srcAddr, proto: 1, payload: icmp)
                writePacket(packet, family: 4)
            } else {
                var icmp6 = Data([1, 4, 0, 0, 0, 0, 0, 0]) // ICMPv6 type 1 code 4 port unreachable
                icmp6.append(quote)
                let sum = transportChecksum(family: 6, srcAddr: dstAddr, dstAddr: srcAddr, proto: 58, segment: icmp6)
                icmp6[2] = UInt8(sum >> 8)
                icmp6[3] = UInt8(sum & 0xFF)
                let packet = buildIPPacket(family: 6, srcAddr: dstAddr, dstAddr: srcAddr, proto: 58, payload: icmp6)
                writePacket(packet, family: 6)
            }
        }
    }

    private func sendICMPUnreachable(family: UInt8, code: UInt8, srcAddr: [UInt8], dstAddr: [UInt8], raw: [UInt8], headerLen: Int) {
        let quoteLen = min(raw.count, headerLen + 8)
        let quote = Data(raw.prefix(quoteLen))
        if family == 4 {
            var icmp = Data([3, code, 0, 0, 0, 0, 0, 0])
            icmp.append(quote)
            let sum = onesComplementChecksum([icmp])
            icmp[2] = UInt8(sum >> 8)
            icmp[3] = UInt8(sum & 0xFF)
            let packet = buildIPPacket(family: 4, srcAddr: dstAddr, dstAddr: srcAddr, proto: 1, payload: icmp)
            writePacket(packet, family: 4)
        } else {
            var icmp6 = Data([1, code, 0, 0, 0, 0, 0, 0])
            icmp6.append(quote)
            let sum = transportChecksum(family: 6, srcAddr: dstAddr, dstAddr: srcAddr, proto: 58, segment: icmp6)
            icmp6[2] = UInt8(sum >> 8)
            icmp6[3] = UInt8(sum & 0xFF)
            let packet = buildIPPacket(family: 6, srcAddr: dstAddr, dstAddr: srcAddr, proto: 58, payload: icmp6)
            writePacket(packet, family: 6)
        }
    }

    private func dispatchTransport(family: UInt8, proto: UInt8, srcAddr: [UInt8], dstAddr: [UInt8], payload: Data, raw: [UInt8], headerLen: Int) {
        if proto == 6 {
            handleTCP(family: family, srcAddr: srcAddr, dstAddr: dstAddr, segment: payload)
        } else if proto == 17 {
            handleUDP(family: family, srcAddr: srcAddr, dstAddr: dstAddr, datagram: payload, raw: raw, headerLen: headerLen)
        }
    }

    // MARK: TCP

    private func handleTCP(family: UInt8, srcAddr: [UInt8], dstAddr: [UInt8], segment: Data) {
        let bytes = [UInt8](segment)
        guard bytes.count >= 20 else { return }
        let srcPort = readBE16(bytes, 0)
        let dstPort = readBE16(bytes, 2)
        let seq = readBE32(bytes, 4)
        let ackNum = readBE32(bytes, 8)
        let dataOffset = Int(bytes[12] >> 4) * 4
        let flags = bytes[13]
        let window = readBE16(bytes, 14)
        guard dataOffset >= 20, dataOffset <= bytes.count else { return }
        let payload = Data(bytes[dataOffset..<bytes.count])

        let key = FlowKey(family: family, proto: 6, srcAddr: srcAddr, srcPort: srcPort, dstAddr: dstAddr, dstPort: dstPort)

        // SYN (new connection)
        if (flags & kTCPSyn) != 0 && (flags & kTCPAck) == 0 {
            if isVirtualDNS(family: family, addr: dstAddr) {
                sendRawRST(family: family, srcAddr: dstAddr, srcPort: dstPort, dstAddr: srcAddr, dstPort: srcPort, seq: 0, ack: seq &+ 1)
                return
            }
            if family == 6 && !hasPhysicalIPv6 {
                // Fail fast on IPv4-only networks so Happy Eyeballs immediately uses IPv4.
                sendRawRST(family: 6, srcAddr: dstAddr, srcPort: dstPort, dstAddr: srcAddr, dstPort: srcPort, seq: 0, ack: seq &+ 1)
                return
            }
            if let existing = tcpFlows[key] {
                if !existing.closed, existing.synAckSent {
                    sendTCP(
                        existing,
                        seq: existing.serverISN,
                        ack: existing.clientNextSeq,
                        flags: kTCPSyn | kTCPAck,
                        payload: Data(),
                        mssOption: kOurMSS
                    )
                }
                return
            }
            guard tcpFlows.count < maxTCPFlows else {
                sendRawRST(family: family, srcAddr: dstAddr, srcPort: dstPort, dstAddr: srcAddr, dstPort: srcPort, seq: 0, ack: seq &+ 1)
                return
            }

            let flow = TCPFlow(key: key, family: family, srcAddr: srcAddr, srcPort: srcPort, dstAddr: dstAddr, dstPort: dstPort)
            flow.clientNextSeq = seq &+ 1
            flow.serverISN = UInt32.random(in: 0...UInt32.max)
            flow.serverNextSeq = flow.serverISN &+ 1
            flow.serverUna = flow.serverISN &+ 1
            flow.clientWindow = max(window, 1)
            flow.clientMSS = Int(kOurMSS)
            // Parse MSS option (kind 2, len 4)
            var optIndex = 20
            while optIndex < dataOffset {
                let kind = bytes[optIndex]
                if kind == 0 { break }
                if kind == 1 { optIndex += 1; continue }
                guard optIndex + 1 < dataOffset else { break }
                let length = Int(bytes[optIndex + 1])
                guard length >= 2, optIndex + length <= dataOffset else { break }
                if kind == 2, length == 4 {
                    let peerMSS = Int(readBE16(bytes, optIndex + 2))
                    flow.clientMSS = max(536, min(peerMSS, Int(kOurMSS)))
                }
                optIndex += length
            }
            tcpFlows[key] = flow

            if !policy.killSwitchEngaged {
                // Defer SYN-ACK until outbound TCP connect succeeds so iOS Happy Eyeballs
                // can immediately fall back when an IP is unreachable.
                startOutboundConnection(flow)
            } else {
                blockFlow(flow, reason: "kill-switch")
            }
            return
        }

        guard let flow = tcpFlows[key], !flow.closed else {
            // No matching flow: answer non-RST packets with RST
            if (flags & kTCPRst) == 0 {
                let segLen = UInt32(payload.count) + (((flags & kTCPSyn) != 0 || (flags & kTCPFin) != 0) ? 1 : 0)
                if (flags & kTCPAck) != 0 {
                    sendRawRST(family: family, srcAddr: dstAddr, srcPort: dstPort, dstAddr: srcAddr, dstPort: srcPort, seq: ackNum, ack: 0)
                } else {
                    sendRawRST(family: family, srcAddr: dstAddr, srcPort: dstPort, dstAddr: srcAddr, dstPort: srcPort, seq: 0, ack: seq &+ segLen)
                }
            }
            return
        }

        flow.lastActivity = Date()

        if (flags & kTCPRst) != 0 {
            closeTCPFlow(flow, sendRST: false)
            return
        }

        if flow.isSynReceived {
            if (flags & kTCPSyn) != 0 {
                // Retransmitted SYN
                sendTCP(
                    flow,
                    seq: flow.serverISN,
                    ack: flow.clientNextSeq,
                    flags: kTCPSyn | kTCPAck,
                    payload: Data(),
                    mssOption: kOurMSS
                )
                return
            }
            if (flags & kTCPAck) != 0 {
                flow.isSynReceived = false
            }
        }

        if (flags & kTCPAck) != 0 {
            flow.clientWindow = max(window, 1)
            processClientAck(flow, ackNum: ackNum)
            if flow.closed { return }
        }

        let fin = (flags & kTCPFin) != 0
        if !payload.isEmpty || fin {
            processClientPayload(flow, seq: seq, payload: payload, fin: fin)
        } else if !flow.pendingRead.isEmpty {
            flushPendingRead(flow)
        }
    }

    private func processClientAck(_ flow: TCPFlow, ackNum: UInt32) {
        var acknowledgedAny = false
        while let first = flow.unacked.first {
            let segEnd = first.seq &+ UInt32(first.payload.count) &+ ((first.flags & kTCPFin) != 0 ? 1 : 0)
            if seqLessEqual(segEnd, ackNum) {
                flow.unacked.removeFirst()
                flow.serverUna = segEnd
                flow.retryInterval = 0.5
                acknowledgedAny = true
                if (first.flags & kTCPFin) != 0 {
                    flow.finAcked = true
                }
            } else {
                break
            }
        }
        if acknowledgedAny {
            flushPendingRead(flow)
            if flow.finAcked && flow.clientFinReceived && flow.finSent && flow.pendingRead.isEmpty {
                closeTCPFlow(flow, sendRST: false)
            }
        }
    }

    private func processClientPayload(_ flow: TCPFlow, seq: UInt32, payload: Data, fin: Bool) {
        var data = payload
        var segSeq = seq

        if seqLess(segSeq, flow.clientNextSeq) {
            let overlap = Int(flow.clientNextSeq &- segSeq)
            if overlap >= data.count {
                if !fin || flow.clientFinReceived {
                    sendPureACK(flow)
                    return
                }
                data = Data()
                segSeq = flow.clientNextSeq
            } else {
                data = data.subdata(in: overlap..<data.count)
                segSeq = flow.clientNextSeq
            }
        }

        if seqLess(flow.clientNextSeq, segSeq) {
            if var existing = flow.ooo[segSeq] {
                if data.count > existing.data.count {
                    existing.data = data
                }
                existing.fin = existing.fin || fin
                flow.ooo[segSeq] = existing
            } else {
                flow.ooo[segSeq] = TCPFlow.OOOSegment(data: data, fin: fin)
            }
            sendPureACK(flow)
            return
        }

        acceptInOrderData(flow, data: data, fin: fin)

        while let next = flow.ooo.removeValue(forKey: flow.clientNextSeq) {
            acceptInOrderData(flow, data: next.data, fin: next.fin)
        }
        sendPureACK(flow)
    }

    private func acceptInOrderData(_ flow: TCPFlow, data: Data, fin: Bool) {
        if !data.isEmpty {
            flow.clientNextSeq = flow.clientNextSeq &+ UInt32(data.count)
            feedClientData(flow, data)
        }
        if fin {
            if flow.clientFinReceived { return }
            flow.clientNextSeq = flow.clientNextSeq &+ 1
            flow.clientFinReceived = true
            if flow.inspectionState == .allowed, flow.outboundConnected, flow.outboundFD >= 0 {
                Darwin.shutdown(flow.outboundFD, SHUT_WR)
            }
        }
    }

    private func feedClientData(_ flow: TCPFlow, _ data: Data) {
        if flow.dstPort == 53, flow.inspectionState == .awaitingData {
            allowFlow(flow)
            flow.pendingWrite.append(data)
            flushOutbound(flow)
            return
        }
        switch flow.inspectionState {
        case .blocked:
            return
        case .allowed:
            flow.pendingWrite.append(data)
            flushOutbound(flow)
        case .awaitingData:
            flow.handshakeBuffer.append(data)
            classifyClientHello(flow)
        case .verifying, .passiveTLS12:
            flow.handshakeBuffer.append(data)
        }
    }

    private func classifyClientHello(_ flow: TCPFlow) {
        let buffer = flow.handshakeBuffer
        guard buffer.count >= 2 else { return }
        let header = [UInt8](buffer.prefix(5))

        // Not TLS: let non-TLS protocols pass through untouched.
        if !(header[0] == 0x16 && header[1] == 0x03) {
            allowFlow(flow)
            return
        }

        guard buffer.count >= 5 else { return }
        let recordLength = Int(readBE16(header, 3))
        guard recordLength > 0, recordLength <= 16384 else {
            allowFlow(flow)
            return
        }
        guard buffer.count >= 5 + recordLength else {
            if buffer.count > 64 * 1024 {
                blockFlow(flow, reason: ThreatKind.inspectionFailed.rawValue)
            }
            return
        }

        let record = Data(buffer.prefix(5 + recordLength))
        // Non-ClientHello handshake records (e.g. custom binary/mmtls framing): pass through unless halted.
        guard record.count >= 6, record[5] == 0x01 else {
            if policy.killSwitchEngaged {
                blockFlow(flow, reason: "kill-switch")
            } else {
                allowFlow(flow)
            }
            return
        }

        // Direct-IP HTTPS / HTTPDNS or SNI-less TLS cannot be probed by hostname; pass through on normal networks.
        guard let host = TLSHandshakeInspector.extractSNI(fromClientHello: record), !host.isEmpty else {
            if policy.killSwitchEngaged {
                blockFlow(flow, reason: "kill-switch")
            } else {
                allowFlow(flow)
            }
            return
        }

        flow.sniHost = host

        if policy.killSwitchEngaged && !policy.isAllowlisted(host: host) {
            blockFlow(flow, reason: "kill-switch")
            return
        }
        if policy.isAllowlisted(host: host) || isLocalHostName(host) {
            allowFlow(flow)
            return
        }

        // Forward the TLS ClientHello upstream right away (it contains no application data yet)
        // so the real handshake and our verification can proceed in parallel.
        let recordTotalLength = 5 + recordLength
        if flow.handshakeBuffer.count >= recordTotalLength {
            let clientHelloRecord = Data(flow.handshakeBuffer.prefix(recordTotalLength))
            flow.handshakeBuffer.removeFirst(recordTotalLength)
            flow.pendingWrite.append(clientHelloRecord)
            if !flow.outboundConnectStarted {
                startOutboundConnection(flow)
            }
            flushOutbound(flow)
        }
        flow.streamResponseDuringVerification = policy.aggressiveMode

        // Clients that do not offer TLS 1.3 negotiate a plaintext ServerHello/Certificate,
        // so we inspect the real handshake passively without sending any extra probe.
        if !TLSHandshakeInspector.clientOffersTLS13(fromClientHello: record) {
            flow.inspectionState = .passiveTLS12
            flow.passiveRecordBuffer = Data()
            flow.passiveHandshakeBuffer = Data()
            flow.passiveParseStopped = false
            return
        }

        flow.inspectionState = .verifying
        flow.passiveRecordBuffer = Data()
        flow.passiveHandshakeBuffer = Data()
        flow.passiveParseStopped = false
        let connectIP = addressString(family: flow.family, bytes: flow.dstAddr)
        let policySnapshot = policy

        verifier.verify(host: host, port: flow.dstPort, connectIP: connectIP, policy: policySnapshot) { [weak self, weak flow] outcome in
            guard let self else { return }
            self.queue.async {
                guard let flow, !flow.closed else { return }
                self.handleVerificationOutcome(flow, host: host, outcome: outcome)
            }
        }
    }

    private func handleVerificationOutcome(_ flow: TCPFlow, host: String, outcome: VerificationOutcome) {
        guard !flow.closed, flow.inspectionState == .verifying else { return }
        if outcome.blocked {
            // Inconclusive probe failures (timeouts, unparseable handshake, etc.) are fail-closed
            // silently: close the flow but do NOT record an attack event or notification.
            blockFlow(flow, reason: outcome.reason ?? "blocked")
            return
        }
        // Re-check live kill switch state before letting traffic through.
        let livePolicy = CertGuardStore.shared.loadPolicy()
        self.policy = livePolicy
        if livePolicy.killSwitchEngaged && !livePolicy.isAllowlisted(host: host) {
            blockFlow(flow, reason: "kill-switch")
            return
        }
        flow.inspectionState = .allowed
        if !flow.handshakeBuffer.isEmpty {
            flow.pendingWrite.append(flow.handshakeBuffer)
            flow.handshakeBuffer.removeAll(keepingCapacity: false)
        }
        if !flow.outboundConnectStarted {
            startOutboundConnection(flow)
        }
        flushOutbound(flow)
        if flow.clientFinReceived, flow.outboundConnected, flow.outboundFD >= 0 {
            Darwin.shutdown(flow.outboundFD, SHUT_WR)
        }
        flushPendingRead(flow)
        if !outcome.isInconclusive {
            notifyNetworkRestoredIfNeeded()
        }
    }

    private func allowFlow(_ flow: TCPFlow) {
        guard !flow.closed else { return }
        if policy.killSwitchEngaged {
            let host = flow.sniHost ?? ""
            if !(!host.isEmpty && policy.isAllowlisted(host: host)) && flow.dstPort != 53 {
                blockFlow(flow, reason: "kill-switch")
                return
            }
        }
        flow.inspectionState = .allowed
        if !flow.handshakeBuffer.isEmpty {
            flow.pendingWrite.append(flow.handshakeBuffer)
            flow.handshakeBuffer.removeAll(keepingCapacity: false)
        }
        if !flow.outboundConnectStarted {
            startOutboundConnection(flow)
        }
        flushOutbound(flow)
        if flow.clientFinReceived, flow.outboundConnected, flow.outboundFD >= 0 {
            Darwin.shutdown(flow.outboundFD, SHUT_WR)
        }
        flushPendingRead(flow)
    }

    private func blockFlow(_ flow: TCPFlow, reason: String) {
        guard !flow.closed else { return }
        flow.inspectionState = .blocked
        sendTCP(flow, seq: flow.serverNextSeq, ack: flow.clientNextSeq, flags: kTCPRst | kTCPAck, payload: Data())
        closeTCPFlow(flow, sendRST: false)
    }

    // MARK: - Passive TLS 1.2 Handshake Inspection (No Extra Probe)

    private func processPassiveServerData(_ flow: TCPFlow, chunk: Data) {
        flow.passiveRecordBuffer.append(chunk)
        var processedRecords = 0
        while processedRecords < 64 {
            let buffer = flow.passiveRecordBuffer
            guard buffer.count >= 5 else { return }
            let header = [UInt8](buffer.prefix(5))
            let contentType = header[0]
            let length = Int(readBE16(header, 3))
            guard length >= 0, length <= 18432 else {
                failPassiveFlow(flow)
                return
            }
            guard buffer.count >= 5 + length else { return }
            // NOTE: Data.removeFirst() advances startIndex; never index a post-removeFirst Data
            // with absolute offsets. Re-base the remaining bytes with Data(...) instead.
            let payload = Data(buffer.dropFirst(5).prefix(length))
            flow.passiveRecordBuffer = Data(buffer.dropFirst(5 + length))
            processedRecords += 1

            switch contentType {
            case 0x14: // ChangeCipherSpec before Certificate
                if flow.inspectionState == .passiveTLS12 {
                    // Resumed handshake (no certificate sent); client still authenticates via Finished.
                    allowFlow(flow)
                } else {
                    stopPassiveFallback(flow)
                }
                return
            case 0x15: // Alert
                if flow.inspectionState == .passiveTLS12 {
                    failPassiveFlow(flow)
                }
                return
            case 0x16: // Plaintext Handshake
                flow.passiveHandshakeBuffer.append(payload)
                if processPassiveHandshake(flow) { return }
            case 0x17: // Encrypted data before Certificate (TLS 1.3 encrypted handshake)
                if flow.inspectionState == .passiveTLS12 {
                    failPassiveFlow(flow)
                } else {
                    stopPassiveFallback(flow)
                }
                return
            default:
                break
            }
        }
    }

    private func processPassiveHandshake(_ flow: TCPFlow) -> Bool {
        var processedMessages = 0
        while flow.passiveHandshakeBuffer.count >= 4, processedMessages < 64 {
            let header = [UInt8](flow.passiveHandshakeBuffer.prefix(4))
            let msgType = header[0]
            let length = (Int(header[1]) << 16) | (Int(header[2]) << 8) | Int(header[3])
            guard length >= 0, length <= 1_048_576 else {
                failPassiveFlow(flow)
                return true
            }
            guard flow.passiveHandshakeBuffer.count >= 4 + length else { return false }
            let handshakeBuffer = flow.passiveHandshakeBuffer
            let body = Data(handshakeBuffer.dropFirst(4).prefix(length))
            flow.passiveHandshakeBuffer = Data(handshakeBuffer.dropFirst(4 + length))
            processedMessages += 1

            if msgType == 0x0B { // Certificate
                let certificates = TLSHandshakeInspector.parseTLS12CertificateList(body: body)
                handlePassiveCertificates(flow, certificates: certificates)
                return true
            }
        }
        return false
    }

    private func handlePassiveCertificates(_ flow: TCPFlow, certificates: [Data]) {
        guard !certificates.isEmpty else {
            failPassiveFlow(flow)
            return
        }
        let host = flow.sniHost ?? ""
        let remoteIP = addressString(family: flow.family, bytes: flow.dstAddr)
        CertGuardStore.shared.updateStatus { $0.inspectedConnections += 1 }
        let probe = RawTLSProbeResult(
            host: host,
            port: flow.dstPort,
            remoteIP: remoteIP,
            tlsVersion: "TLS 1.2",
            rawCertificates: certificates,
            error: nil
        )
        let analysis = TLSHandshakeInspector.analyze(probe: probe, policy: policy)
        guard isCurrentNetwork else {
            blockFlow(flow, reason: "network-changed")
            return
        }
        let outcome = verifier.handleAnalysis(
            host: host,
            port: flow.dstPort,
            remoteIP: remoteIP,
            tlsVersion: "TLS 1.2",
            analysis: analysis,
            policy: policy
        )
        if outcome.blocked {
            blockFlow(flow, reason: outcome.reason ?? "blocked")
        } else {
            if !outcome.isInconclusive {
                verifier.recordPassiveOutcome(host: host, port: flow.dstPort, connectIP: remoteIP, outcome: outcome)
            }
            allowFlow(flow)
            if !outcome.isInconclusive {
                notifyNetworkRestoredIfNeeded()
            }
        }
    }

    private func stopPassiveFallback(_ flow: TCPFlow) {
        flow.passiveParseStopped = true
        flow.passiveRecordBuffer = Data()
        flow.passiveHandshakeBuffer = Data()
    }

    private func failPassiveFlow(_ flow: TCPFlow) {
        // Handshake failed / unparseable on the real connection; the client could not have
        // completed TLS anyway, so just reset silently without logging a threat event.
        blockFlow(flow, reason: "handshake-failed")
    }

    private func isLocalHostName(_ host: String) -> Bool {
        let lower = host.lowercased()
        return lower == "localhost" || lower.hasSuffix(".local")
    }

    // MARK: Outbound TCP Socket

    private func startOutboundConnection(_ flow: TCPFlow) {
        guard !flow.outboundConnectStarted, !flow.closed, flow.outboundFD < 0 else { return }
        flow.outboundConnectStarted = true
        flow.connectStartedAt = Date()

        let (targetAddr, targetPort) = (flow.dstAddr, flow.dstPort)
        let fd = Darwin.socket(flow.family == 6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            outboundDidFail(flow)
            return
        }

        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        let sockAddr = makeSockAddr(family: flow.family, addr: targetAddr, port: targetPort)
        let result = sockAddr.withUnsafeBytes { raw -> Int32 in
            guard let base = raw.bindMemory(to: sockaddr.self).baseAddress else { return -1 }
            return Darwin.connect(fd, base, socklen_t(sockAddr.count))
        }

        if result == 0 {
            flow.outboundFD = fd
            outboundDidConnect(flow)
            return
        }
        if errno == EINPROGRESS {
            flow.outboundFD = fd
            flow.outboundConnecting = true
            let source = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
            source.setEventHandler { [weak self, weak flow] in
                guard let self, let flow, !flow.closed else { return }
                var socketError: Int32 = 0
                var len = socklen_t(MemoryLayout<Int32>.size)
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &len)
                flow.connectSource?.cancel()
                flow.connectSource = nil
                flow.outboundConnecting = false
                if socketError == 0 {
                    self.outboundDidConnect(flow)
                } else {
                    self.outboundDidFail(flow)
                }
            }
            source.resume()
            flow.connectSource = source
            return
        }

        Darwin.close(fd)
        outboundDidFail(flow)
    }

    private func outboundDidConnect(_ flow: TCPFlow) {
        guard !flow.closed else { return }
        flow.outboundConnected = true
        flow.connectStartedAt = nil
        if !flow.synAckSent {
            flow.synAckSent = true
            sendTCP(
                flow,
                seq: flow.serverISN,
                ack: flow.clientNextSeq,
                flags: kTCPSyn | kTCPAck,
                payload: Data(),
                mssOption: kOurMSS
            )
        }
        let fd = flow.outboundFD

        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self, weak flow] in
            guard let self, let flow else { return }
            self.drainOutboundRead(flow)
        }
        source.resume()
        flow.readSource = source

        flushOutbound(flow)
        if flow.clientFinReceived {
            Darwin.shutdown(fd, SHUT_WR)
        }
    }

    private func outboundDidFail(_ flow: TCPFlow) {
        guard !flow.closed else { return }
        flow.outboundConnectFailed = true
        flow.connectStartedAt = nil
        if !flow.synAckSent {
            sendRawRST(
                family: flow.family,
                srcAddr: flow.dstAddr,
                srcPort: flow.dstPort,
                dstAddr: flow.srcAddr,
                dstPort: flow.srcPort,
                seq: 0,
                ack: flow.clientNextSeq
            )
            closeTCPFlow(flow, sendRST: false)
            return
        }
        blockFlow(flow, reason: "upstream-failed")
    }

    private func flushOutbound(_ flow: TCPFlow) {
        guard flow.outboundConnected, flow.outboundFD >= 0, !flow.closed else { return }
        let previousWindow = flow.lastAdvertisedWindow

        while !flow.pendingWrite.isEmpty {
            let sent = flow.pendingWrite.withUnsafeBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.send(flow.outboundFD, base, flow.pendingWrite.count, 0)
            }
            if sent > 0 {
                flow.pendingWrite.removeFirst(sent)
                flow.lastActivity = Date()
            } else if sent < 0, errno == EINTR {
                continue
            } else if sent < 0, errno == EAGAIN || errno == EWOULDBLOCK {
                installWriteSource(flow)
                return
            } else {
                closeTCPFlow(flow, sendRST: true)
                return
            }
        }
        removeWriteSource(flow)

        // Announce a reopened receive window once the backlog drains.
        let newWindow = advertisedWindow(for: flow)
        if !flow.isSynReceived, previousWindow < 32768, newWindow >= previousWindow &+ 8192 {
            sendPureACK(flow)
        }
    }

    private func advertisedWindow(for flow: TCPFlow) -> UInt16 {
        let buffered = min(flow.pendingWrite.count, 65535)
        return UInt16(max(0, 65535 - buffered))
    }

    private func installWriteSource(_ flow: TCPFlow) {
        guard flow.writeSource == nil, flow.outboundFD >= 0 else { return }
        let fd = flow.outboundFD
        let source = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self, weak flow] in
            guard let self, let flow else { return }
            self.flushOutbound(flow)
        }
        source.resume()
        flow.writeSource = source
    }

    private func removeWriteSource(_ flow: TCPFlow) {
        flow.writeSource?.cancel()
        flow.writeSource = nil
    }

    private func drainOutboundRead(_ flow: TCPFlow) {
        guard !flow.closed, flow.outboundFD >= 0 else { return }
        var buffer = [UInt8](repeating: 0, count: 16384)
        while true {
            let n = Darwin.recv(flow.outboundFD, &buffer, buffer.count, 0)
            if n > 0 {
                flow.lastActivity = Date()
                flow.pendingRead.append(contentsOf: buffer[0..<n])
                if flow.inspectionState == .passiveTLS12
                    || (flow.inspectionState == .verifying && !flow.passiveParseStopped) {
                    processPassiveServerData(flow, chunk: Data(buffer[0..<n]))
                    if flow.closed { break }
                }
                flushPendingRead(flow)
                if flow.pendingRead.count >= 192 * 1024, let source = flow.readSource, !flow.readSourceSuspended {
                    source.suspend()
                    flow.readSourceSuspended = true
                    break
                }
            } else if n == 0 {
                flow.upstreamEOF = true
                cancelReadSource(flow)
                flushPendingRead(flow)
                break
            } else {
                if errno == EAGAIN || errno == EWOULDBLOCK { break }
                if errno == EINTR { continue }
                closeTCPFlow(flow, sendRST: true)
                break
            }
        }
    }

    private func flushPendingRead(_ flow: TCPFlow) {
        guard !flow.closed else { return }
        let allowedToSend = flow.inspectionState == .allowed
            || (flow.streamResponseDuringVerification
                && (flow.inspectionState == .verifying || flow.inspectionState == .passiveTLS12))
        guard allowedToSend else { return }

        while !flow.pendingRead.isEmpty {
            let inFlight = Int(flow.serverNextSeq &- flow.serverUna)
            let window = Int(flow.clientWindow)
            let available = max(0, window - inFlight)
            guard available > 0 else { break }
            let chunkLength = min(flow.clientMSS, min(available, flow.pendingRead.count))
            guard chunkLength > 0 else { break }
            let chunk = Data(flow.pendingRead.prefix(chunkLength))
            flow.pendingRead.removeFirst(chunkLength)
            sendDataSegment(flow, flags: kTCPPsh | kTCPAck, payload: chunk)
        }

        if flow.upstreamEOF, flow.pendingRead.isEmpty, !flow.finSent, !flow.closed {
            flow.finSent = true
            sendDataSegment(flow, flags: kTCPFin | kTCPAck, payload: Data())
        }

        if flow.readSourceSuspended, flow.pendingRead.count < 64 * 1024, let source = flow.readSource {
            source.resume()
            flow.readSourceSuspended = false
        }
    }

    private func sendDataSegment(_ flow: TCPFlow, flags: UInt8, payload: Data) {
        let seq = flow.serverNextSeq
        sendTCP(flow, seq: seq, ack: flow.clientNextSeq, flags: flags, payload: payload)
        flow.unacked.append(TCPFlow.UnackedSegment(seq: seq, payload: payload, flags: flags, sentAt: Date(), retries: 0))
        var advance = UInt32(payload.count)
        if (flags & kTCPFin) != 0 { advance &+= 1 }
        flow.serverNextSeq = flow.serverNextSeq &+ advance
    }

    private func sendPureACK(_ flow: TCPFlow) {
        sendTCP(flow, seq: flow.serverNextSeq, ack: flow.clientNextSeq, flags: kTCPAck, payload: Data())
    }

    private func cancelReadSource(_ flow: TCPFlow) {
        if let source = flow.readSource {
            if flow.readSourceSuspended {
                source.resume()
                flow.readSourceSuspended = false
            }
            source.cancel()
            flow.readSource = nil
        }
    }

    private func closeTCPFlow(_ flow: TCPFlow, sendRST: Bool) {
        guard !flow.closed else { return }
        flow.closed = true
        if tcpFlows[flow.key] === flow {
            tcpFlows.removeValue(forKey: flow.key)
        }
        if sendRST, flow.outboundConnected || flow.outboundConnecting {
            sendTCP(flow, seq: flow.serverNextSeq, ack: flow.clientNextSeq, flags: kTCPRst | kTCPAck, payload: Data())
        }
        flow.connectSource?.cancel()
        flow.connectSource = nil
        cancelReadSource(flow)
        removeWriteSource(flow)
        if flow.outboundFD >= 0 {
            Darwin.close(flow.outboundFD)
            flow.outboundFD = -1
        }
        flow.outboundConnected = false
        flow.outboundConnecting = false
        flow.pendingRead.removeAll(keepingCapacity: false)
        flow.pendingWrite.removeAll(keepingCapacity: false)
        flow.handshakeBuffer = Data()
        flow.passiveRecordBuffer = Data()
        flow.passiveHandshakeBuffer = Data()
        flow.unacked.removeAll()
        flow.ooo.removeAll()
    }

    // MARK: UDP & DNS

    private func handleUDP(family: UInt8, srcAddr: [UInt8], dstAddr: [UInt8], datagram: Data, raw: [UInt8], headerLen: Int) {
        let bytes = [UInt8](datagram)
        guard bytes.count >= 8 else { return }
        let srcPort = readBE16(bytes, 0)
        let dstPort = readBE16(bytes, 2)
        let udpLength = Int(readBE16(bytes, 4))
        let end = min(bytes.count, max(8, udpLength))
        guard end >= 8 else { return }
        let payload = Data(bytes[8..<end])

        // Reject QUIC immediately with ICMP Port Unreachable so clients fall back to TCP TLS
        // without waiting several seconds for QUIC timeouts.
        if dstPort == 443 {
            sendICMPUnreachable(family: family, code: family == 6 ? 4 : 3, srcAddr: srcAddr, dstAddr: dstAddr, raw: raw, headerLen: headerLen)
            return
        }

        // Ignore multicast / broadcast.
        if family == 4, let first = dstAddr.first, first >= 224 { return }
        if family == 6, dstAddr.first == 0xFF { return }

        // Route virtual tunnel DNS queries through physical-interface-scoped system DNS
        // (DNSServiceQueryRecord) so they use the active network's native resolver without
        // looping back into utun.
        if dstPort == 53 && isVirtualDNS(family: family, addr: dstAddr) {
            startSystemDNSQuery(family: family, srcAddr: srcAddr, srcPort: srcPort, dstAddr: dstAddr, dstPort: dstPort, payload: payload)
            return
        }

        // Fail fast on IPv6 UDP when the active uplink has no global IPv6 route.
        if family == 6 && !hasPhysicalIPv6 {
            sendICMPUnreachable(family: 6, code: 0, srcAddr: srcAddr, dstAddr: dstAddr, raw: raw, headerLen: headerLen)
            return
        }

        // On IPv4-only uplinks, answer AAAA immediately with NOERROR/NODATA so apps
        // never waste time waiting for unreachable IPv6 addresses.
        if dstPort == 53, !hasPhysicalIPv6, DNSMessage.queryType(for: payload) == 28,
           let nodata = DNSMessage.emptyNoDataResponse(for: payload) {
            let packet = buildUDPPacket(
                family: family,
                srcAddr: dstAddr,
                srcPort: 53,
                dstAddr: srcAddr,
                dstPort: srcPort,
                payload: nodata
            )
            writePacket(packet, family: family)
            return
        }

        // Kill switch blocks non-allowlisted UDP except DNS so allowlisted hosts can still resolve.
        if policy.killSwitchEngaged && dstPort != 53 {
            return
        }

        let key = FlowKey(family: family, proto: 17, srcAddr: srcAddr, srcPort: srcPort, dstAddr: dstAddr, dstPort: dstPort)
        if let flow = udpFlows[key] {
            flow.lastActivity = Date()
            if !payload.isEmpty {
                _ = payload.withUnsafeBytes { raw -> Int in
                    guard let base = raw.baseAddress else { return -1 }
                    return Darwin.send(flow.outboundFD, base, payload.count, 0)
                }
            }
            return
        }

        guard udpFlows.count < maxUDPFlows else { return }

        let fd = Darwin.socket(family == 6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return }
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        let sockAddr = makeSockAddr(family: family, addr: dstAddr, port: dstPort)
        let connectResult = sockAddr.withUnsafeBytes { raw -> Int32 in
            guard let base = raw.bindMemory(to: sockaddr.self).baseAddress else { return -1 }
            return Darwin.connect(fd, base, socklen_t(sockAddr.count))
        }
        guard connectResult == 0 else {
            Darwin.close(fd)
            return
        }

        let flow = UDPFlow(key: key, family: family, srcAddr: srcAddr, srcPort: srcPort, dstAddr: dstAddr, dstPort: dstPort)
        flow.outboundFD = fd

        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self, weak flow] in
            guard let self, let flow, !flow.closed else { return }
            self.drainUDPRead(flow)
        }
        source.resume()
        flow.readSource = source
        udpFlows[key] = flow

        if !payload.isEmpty {
            _ = payload.withUnsafeBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.send(fd, base, payload.count, 0)
            }
        }
    }

    private func drainUDPRead(_ flow: UDPFlow) {
        guard !flow.closed, flow.outboundFD >= 0 else { return }
        var buffer = [UInt8](repeating: 0, count: 65535)
        while true {
            let n = Darwin.recv(flow.outboundFD, &buffer, buffer.count, 0)
            if n > 0 {
                flow.lastActivity = Date()
                var payload = Data(buffer[0..<n])
                // Zero ordinary and negative SOA TTLs on DNS replies so cached records
                // from one network can never poison lookups after switching networks.
                if flow.dstPort == 53, let rewritten = DNSMessage.zeroTTLs(in: payload) {
                    payload = rewritten
                }
                let packet = buildUDPPacket(
                    family: flow.family,
                    srcAddr: flow.dstAddr,
                    srcPort: flow.dstPort,
                    dstAddr: flow.srcAddr,
                    dstPort: flow.srcPort,
                    payload: payload
                )
                writePacket(packet, family: flow.family)
            } else if n < 0, errno == EAGAIN || errno == EWOULDBLOCK {
                return
            } else if n < 0, errno == EINTR {
                continue
            } else if n == 0 {
                closeUDPFlow(flow)
                return
            } else {
                closeUDPFlow(flow)
                return
            }
        }
    }

    private func isVirtualDNS(family: UInt8, addr: [UInt8]) -> Bool {
        family == 4 && addr.count == 4 && addr[0] == 198 && addr[1] == 18 && addr[2] == 0 && addr[3] >= 53 && addr[3] <= 253
    }

    private func sendDNSResponse(family: UInt8, srcAddr: [UInt8], srcPort: UInt16, dstAddr: [UInt8], dstPort: UInt16, payload: Data) {
        let packet = buildUDPPacket(
            family: family,
            srcAddr: dstAddr,
            srcPort: dstPort,
            dstAddr: srcAddr,
            dstPort: srcPort,
            payload: payload
        )
        writePacket(packet, family: family)
    }

    private func sendDNSServFail(family: UInt8, srcAddr: [UInt8], srcPort: UInt16, dstAddr: [UInt8], dstPort: UInt16, query: Data) {
        if let resp = DNSMessage.replyHeader(for: query) {
            sendDNSResponse(family: family, srcAddr: srcAddr, srcPort: srcPort, dstAddr: dstAddr, dstPort: dstPort, payload: resp)
        }
    }

    private func startSystemDNSQuery(family: UInt8, srcAddr: [UInt8], srcPort: UInt16, dstAddr: [UInt8], dstPort: UInt16, payload: Data) {
        guard let q = DNSMessage.parseQuestion(for: payload) else {
            sendDNSServFail(family: family, srcAddr: srcAddr, srcPort: srcPort, dstAddr: dstAddr, dstPort: dstPort, query: payload)
            return
        }
        // Immediately suppress AAAA on IPv4-only uplinks and HTTPS/SVCB queries (type 65).
        if (q.type == 28 && !hasPhysicalIPv6) || q.type == 65 {
            if let nodata = DNSMessage.emptyNoDataResponse(for: payload) {
                sendDNSResponse(family: family, srcAddr: srcAddr, srcPort: srcPort, dstAddr: dstAddr, dstPort: dstPort, payload: nodata)
            }
            return
        }
        let ifIdx = activeInterfaceIndex != 0 ? activeInterfaceIndex : currentNetworkState().interfaceIndex
        // Never pass interfaceIndex 0 (any), which would route the query back into utun.
        guard ifIdx != 0, dnsQueries.count < maxDNSQueries else {
            sendDNSServFail(family: family, srcAddr: srcAddr, srcPort: srcPort, dstAddr: dstAddr, dstPort: dstPort, query: payload)
            return
        }

        let query = SystemDNSQuery(
            engine: self,
            family: family,
            srcAddr: srcAddr,
            srcPort: srcPort,
            dstAddr: dstAddr,
            dstPort: dstPort,
            queryData: payload,
            qtype: q.type
        )
        var sdRef: DNSServiceRef?
        let queryName = q.name.isEmpty ? "." : q.name
        let err = DNSServiceQueryRecord(
            &sdRef,
            DNSServiceFlags(kDNSServiceFlagsTimeout),
            ifIdx,
            queryName,
            q.type,
            q.qclass,
            Self.dnsServiceCallback,
            Unmanaged.passUnretained(query).toOpaque()
        )
        guard err == kDNSServiceErr_NoError, let ref = sdRef else {
            sendDNSServFail(family: family, srcAddr: srcAddr, srcPort: srcPort, dstAddr: dstAddr, dstPort: dstPort, query: payload)
            return
        }
        query.sdRef = ref
        dnsQueries[ObjectIdentifier(query)] = query
        let qErr = DNSServiceSetDispatchQueue(ref, queue)
        guard qErr == kDNSServiceErr_NoError else {
            finishSystemDNSQuery(query, errorCode: qErr)
            return
        }
        let work = DispatchWorkItem { [weak self, weak query] in
            guard let self, let query else { return }
            self.finishSystemDNSQuery(query, errorCode: DNSServiceErrorType(kDNSServiceErr_Timeout), timedOut: true)
        }
        query.timeoutWork = work
        queue.asyncAfter(deadline: .now() + .seconds(4), execute: work)
    }

    private static let dnsServiceCallback: DNSServiceQueryRecordReply = { _, flags, _, errorCode, _, rrtype, rrclass, rdlen, rdata, _, context in
        guard let context else { return }
        let query = Unmanaged<SystemDNSQuery>.fromOpaque(context).takeUnretainedValue()
        guard !query.finished, let engine = query.engine else { return }
        if errorCode == kDNSServiceErr_NoError {
            if (flags & UInt32(kDNSServiceFlagsAdd)) != 0, rdlen > 0, let rdata {
                if !(rrtype == 28 && !engine.hasPhysicalIPv6) {
                    query.answers.append(DNSMessage.AnswerRecord(
                        type: rrtype,
                        rclass: rrclass,
                        rdata: Data(bytes: rdata, count: Int(rdlen))
                    ))
                }
            }
            if (flags & UInt32(kDNSServiceFlagsMoreComing)) == 0 {
                engine.finishSystemDNSQuery(query, errorCode: DNSServiceErrorType(kDNSServiceErr_NoError))
            }
        } else {
            engine.finishSystemDNSQuery(query, errorCode: errorCode)
        }
    }

    private func finishSystemDNSQuery(_ query: SystemDNSQuery, errorCode: DNSServiceErrorType, timedOut: Bool = false) {
        guard !query.finished else { return }
        query.finished = true
        query.timeoutWork?.cancel()
        query.timeoutWork = nil
        if let ref = query.sdRef {
            query.sdRef = nil
            DNSServiceRefDeallocate(ref)
        }
        dnsQueries.removeValue(forKey: ObjectIdentifier(query))

        let rcode: UInt8
        if !query.answers.isEmpty {
            rcode = 0
        } else if errorCode == kDNSServiceErr_NoSuchRecord {
            rcode = query.qtype == 1 ? 3 : 0
        } else if timedOut || errorCode != kDNSServiceErr_NoError {
            rcode = 2
        } else {
            rcode = 0
        }
        if let resp = DNSMessage.buildResponse(for: query.queryData, rcode: rcode, answers: query.answers) {
            sendDNSResponse(
                family: query.family,
                srcAddr: query.srcAddr,
                srcPort: query.srcPort,
                dstAddr: query.dstAddr,
                dstPort: query.dstPort,
                payload: resp
            )
        }
    }

    private func cancelAllDNSQueries() {
        for query in Array(dnsQueries.values) {
            query.finished = true
            query.timeoutWork?.cancel()
            query.timeoutWork = nil
            if let ref = query.sdRef {
                query.sdRef = nil
                DNSServiceRefDeallocate(ref)
            }
        }
        dnsQueries.removeAll()
    }

    private func closeUDPFlow(_ flow: UDPFlow) {
        guard !flow.closed else { return }
        flow.closed = true
        if udpFlows[flow.key] === flow {
            udpFlows.removeValue(forKey: flow.key)
        }
        flow.readSource?.cancel()
        flow.readSource = nil
        if flow.outboundFD >= 0 {
            Darwin.close(flow.outboundFD)
            flow.outboundFD = -1
        }
    }

    // MARK: Threat / Kill Switch Handling

    private func handleThreatDetected(_ event: SecurityEvent, host: String) {
        policy = CertGuardStore.shared.loadPolicy()
        if policy.blockOnThreat {
            terminateFlows(host: host)
        }
    }

    private func terminateFlows(host: String) {
        let lowered = host.lowercased()
        for flow in Array(tcpFlows.values) {
            if let sni = flow.sniHost?.lowercased(), sni == lowered {
                blockFlow(flow, reason: ThreatKind.inspectionFailed.rawValue)
            }
        }
    }

    private func terminateAllFlows(excludingAllowlisted: Bool) {
        let currentPolicy = policy
        for flow in Array(tcpFlows.values) {
            if excludingAllowlisted, let host = flow.sniHost, currentPolicy.isAllowlisted(host: host) {
                continue
            }
            blockFlow(flow, reason: "kill-switch")
        }
        for flow in Array(udpFlows.values) {
            if excludingAllowlisted && flow.dstPort == 53 { continue }
            closeUDPFlow(flow)
        }
    }

    // MARK: Periodic Maintenance

    private func tick() {
        let now = Date()

        handleNetworkChange()

        for flow in Array(tcpFlows.values) {
            if flow.closed { continue }

            if !flow.unacked.isEmpty, now.timeIntervalSince(flow.unacked[0].sentAt) > flow.retryInterval {
                if flow.unacked[0].retries >= 8 {
                    blockFlow(flow, reason: "retransmit-timeout")
                    continue
                }
                let segment = flow.unacked[0]
                sendTCP(flow, seq: segment.seq, ack: flow.clientNextSeq, flags: segment.flags, payload: segment.payload)
                flow.unacked[0].sentAt = now
                flow.unacked[0].retries += 1
                flow.retryInterval = min(flow.retryInterval * 2, 4.0)
            }

            if flow.outboundConnecting, let started = flow.connectStartedAt, now.timeIntervalSince(started) > 5 {
                outboundDidFail(flow)
                continue
            }
            if flow.isSynReceived, now.timeIntervalSince(flow.lastActivity) > 15 {
                closeTCPFlow(flow, sendRST: false)
            } else if flow.finSent, flow.clientFinReceived, now.timeIntervalSince(flow.lastActivity) > 30 {
                closeTCPFlow(flow, sendRST: false)
            } else if now.timeIntervalSince(flow.lastActivity) > clientTCPIdleTimeout {
                closeTCPFlow(flow, sendRST: false)
            }
        }

        for flow in Array(udpFlows.values) {
            if now.timeIntervalSince(flow.lastActivity) > clientUDPIdleTimeout {
                closeUDPFlow(flow)
            }
        }

    }

    // MARK: Packet Builders

    private func makeSockAddr(family: UInt8, addr: [UInt8], port: UInt16) -> Data {
        if family == 6 {
            var sockAddr = sockaddr_in6()
            sockAddr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            sockAddr.sin6_family = sa_family_t(AF_INET6)
            sockAddr.sin6_port = port.bigEndian
            addr.withUnsafeBytes { raw in
                if let base = raw.baseAddress {
                    memcpy(&sockAddr.sin6_addr, base, min(addr.count, 16))
                }
            }
            return withUnsafeBytes(of: &sockAddr) { Data($0) }
        } else {
            var sockAddr = sockaddr_in()
            sockAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            sockAddr.sin_family = sa_family_t(AF_INET)
            sockAddr.sin_port = port.bigEndian
            addr.withUnsafeBytes { raw in
                if let base = raw.baseAddress {
                    memcpy(&sockAddr.sin_addr, base, min(addr.count, 4))
                }
            }
            return withUnsafeBytes(of: &sockAddr) { Data($0) }
        }
    }

    private func transportChecksum(
        family: UInt8,
        srcAddr: [UInt8],
        dstAddr: [UInt8],
        proto: UInt8,
        segment: Data
    ) -> UInt16 {
        var pseudo = Data()
        pseudo.append(contentsOf: srcAddr)
        pseudo.append(contentsOf: dstAddr)
        if family == 6 {
            let length = UInt32(segment.count)
            pseudo.append(UInt8((length >> 24) & 0xFF))
            pseudo.append(UInt8((length >> 16) & 0xFF))
            pseudo.append(UInt8((length >> 8) & 0xFF))
            pseudo.append(UInt8(length & 0xFF))
            pseudo.append(contentsOf: [0, 0, 0])
            pseudo.append(proto)
        } else {
            pseudo.append(0)
            pseudo.append(proto)
            let length = UInt16(segment.count)
            pseudo.append(UInt8((length >> 8) & 0xFF))
            pseudo.append(UInt8(length & 0xFF))
        }
        return onesComplementChecksum([pseudo, segment])
    }

    private func buildIPPacket(family: UInt8, srcAddr: [UInt8], dstAddr: [UInt8], proto: UInt8, payload: Data) -> Data {
        if family == 6 {
            var packet = Data([0x60, 0x00, 0x00, 0x00])
            appendBE16(&packet, UInt16(payload.count))
            packet.append(proto)
            packet.append(64)
            packet.append(contentsOf: srcAddr)
            packet.append(contentsOf: dstAddr)
            packet.append(payload)
            return packet
        }

        ipID &+= 1
        var packet = Data([0x45, 0x00])
        appendBE16(&packet, UInt16(20 + payload.count))
        appendBE16(&packet, ipID)
        appendBE16(&packet, 0x4000) // Don't Fragment
        packet.append(64)
        packet.append(proto)
        appendBE16(&packet, 0) // checksum placeholder
        packet.append(contentsOf: srcAddr)
        packet.append(contentsOf: dstAddr)
        let headerChecksum = onesComplementChecksum([packet])
        packet[10] = UInt8(headerChecksum >> 8)
        packet[11] = UInt8(headerChecksum & 0xFF)
        packet.append(payload)
        return packet
    }

    private func sendTCP(
        _ flow: TCPFlow,
        seq: UInt32,
        ack: UInt32,
        flags: UInt8,
        payload: Data,
        mssOption: UInt16? = nil
    ) {
        var tcp = Data()
        appendBE16(&tcp, flow.dstPort)
        appendBE16(&tcp, flow.srcPort)
        appendBE32(&tcp, seq)
        appendBE32(&tcp, ack)
        let headerLength = 20 + (mssOption != nil ? 4 : 0)
        tcp.append(UInt8((headerLength / 4) << 4))
        tcp.append(flags)
        let window = advertisedWindow(for: flow)
        flow.lastAdvertisedWindow = window
        appendBE16(&tcp, window)
        appendBE16(&tcp, 0) // checksum placeholder
        appendBE16(&tcp, 0) // urgent pointer
        if let mssOption {
            tcp.append(2)
            tcp.append(4)
            appendBE16(&tcp, mssOption)
        }
        tcp.append(payload)

        let checksum = transportChecksum(
            family: flow.family,
            srcAddr: flow.dstAddr,
            dstAddr: flow.srcAddr,
            proto: 6,
            segment: tcp
        )
        tcp[16] = UInt8(checksum >> 8)
        tcp[17] = UInt8(checksum & 0xFF)

        let packet = buildIPPacket(
            family: flow.family,
            srcAddr: flow.dstAddr,
            dstAddr: flow.srcAddr,
            proto: 6,
            payload: tcp
        )
        writePacket(packet, family: flow.family)
    }

    private func sendRawRST(
        family: UInt8,
        srcAddr: [UInt8],
        srcPort: UInt16,
        dstAddr: [UInt8],
        dstPort: UInt16,
        seq: UInt32,
        ack: UInt32
    ) {
        var tcp = Data()
        appendBE16(&tcp, srcPort)
        appendBE16(&tcp, dstPort)
        appendBE32(&tcp, seq)
        appendBE32(&tcp, ack)
        tcp.append(UInt8((20 / 4) << 4))
        tcp.append(kTCPRst | (ack != 0 ? kTCPAck : 0))
        appendBE16(&tcp, 0)
        appendBE16(&tcp, 0)
        appendBE16(&tcp, 0)

        let checksum = transportChecksum(family: family, srcAddr: srcAddr, dstAddr: dstAddr, proto: 6, segment: tcp)
        tcp[16] = UInt8(checksum >> 8)
        tcp[17] = UInt8(checksum & 0xFF)

        let packet = buildIPPacket(family: family, srcAddr: srcAddr, dstAddr: dstAddr, proto: 6, payload: tcp)
        writePacket(packet, family: family)
    }

    private func buildUDPPacket(
        family: UInt8,
        srcAddr: [UInt8],
        srcPort: UInt16,
        dstAddr: [UInt8],
        dstPort: UInt16,
        payload: Data
    ) -> Data {
        var udp = Data()
        appendBE16(&udp, srcPort)
        appendBE16(&udp, dstPort)
        appendBE16(&udp, UInt16(8 + payload.count))
        appendBE16(&udp, 0) // checksum placeholder
        udp.append(payload)

        let checksum = transportChecksum(
            family: family,
            srcAddr: srcAddr,
            dstAddr: dstAddr,
            proto: 17,
            segment: udp
        )
        var finalChecksum = checksum
        if finalChecksum == 0 {
            finalChecksum = 0xFFFF
        }
        udp[6] = UInt8(finalChecksum >> 8)
        udp[7] = UInt8(finalChecksum & 0xFF)

        return buildIPPacket(family: family, srcAddr: srcAddr, dstAddr: dstAddr, proto: 17, payload: udp)
    }
}
