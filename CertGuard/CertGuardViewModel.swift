import Foundation
import Network
import NetworkExtension
import UserNotifications
import Combine

@MainActor
final class CertGuardViewModel: ObservableObject {
    @Published var vpnStatus: NEVPNStatus = .disconnected
    @Published var runtimeStatus: TunnelRuntimeStatus = CertGuardStore.shared.loadStatus()
    @Published var policy: GuardPolicy = CertGuardStore.shared.loadPolicy()
    @Published var events: [SecurityEvent] = CertGuardStore.shared.loadEvents()
    @Published var auditResults: [NetworkAuditTargetResult] = []
    @Published var isAuditing: Bool = false
    @Published var errorMessage: String?
    @Published var notificationGranted: Bool = false

    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var refreshTimer: Timer?
    private var auditTimer: Timer?
    private var hasRunAutoAudit = false
    private var pathMonitor: NWPathMonitor?
    private let pathMonitorQueue = DispatchQueue(label: "fun.suse.certguard.app.path", qos: .utility)
    private var lastPathSignature = ""
    private var lastKnownHalted = false
    private var lastRestoreAt: Date?

    init() {
        setupNotificationObserver()
        Task {
            await loadVPNManager()
            await checkNotificationStatus()
            syncThreatActivityIfNeeded()
            await runAutoAuditIfNeeded()
        }
        startPolling()
        startAuditTimer()
        startPathMonitor()
    }

    deinit {
        if let statusObserver {
            NotificationCenter.default.removeObserver(statusObserver)
        }
        refreshTimer?.invalidate()
        auditTimer?.invalidate()
        pathMonitor?.cancel()
    }

    var isProtected: Bool {
        vpnStatus == .connected
    }

    var isTransitioning: Bool {
        vpnStatus == .connecting || vpnStatus == .disconnecting || vpnStatus == .reasserting
    }

    var attackEvents: [SecurityEvent] {
        events.filter { $0.isAttack }
    }

    // MARK: - VPN Lifecycle

    func loadVPNManager() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == CertGuardConstants.tunnelBundleID
            }) {
                self.manager = existing
                self.vpnStatus = existing.connection.status
            } else {
                self.manager = nil
                self.vpnStatus = .disconnected
            }
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func toggleProtection() async {
        errorMessage = nil
        if vpnStatus == .connected || vpnStatus == .connecting || vpnStatus == .reasserting {
            // Disable Connect On Demand first, otherwise the tunnel would immediately reconnect.
            if let mgr = manager, mgr.isOnDemandEnabled {
                mgr.isOnDemandEnabled = false
                try? await mgr.saveToPreferences()
                try? await mgr.loadFromPreferences()
            }
            manager?.connection.stopVPNTunnel()
            return
        }

        await requestNotificationPermission()

        do {
            let mgr: NETunnelProviderManager
            if let existing = manager {
                mgr = existing
            } else {
                let created = NETunnelProviderManager()
                let proto = NETunnelProviderProtocol()
                proto.providerBundleIdentifier = CertGuardConstants.tunnelBundleID
                proto.serverAddress = "CertGuard Local Shield"
                // Full-network tunnel: capture everything (including APNs, cellular services
                // and local-network destinations such as the LAN MITM host) and keep routes
                // enforced while iOS re-establishes the tunnel on a network switch.
                proto.includeAllNetworks = true
                proto.excludeAPNs = false
                proto.excludeCellularServices = false
                proto.excludeLocalNetworks = false
                proto.enforceRoutes = true
                created.protocolConfiguration = proto
                created.localizedDescription = CertGuardConstants.tunnelLocalizedDescription
                created.isEnabled = true
                // Keep the protection alive across Wi-Fi / cellular handovers.
                created.isOnDemandEnabled = true
                let connectRule = NEOnDemandRuleConnect()
                connectRule.interfaceTypeMatch = .any
                created.onDemandRules = [connectRule]
                try await created.saveToPreferences()
                try await created.loadFromPreferences()
                self.manager = created
                mgr = created
            }

            var needsSave = !mgr.isEnabled
                || !mgr.isOnDemandEnabled
                || (mgr.onDemandRules?.isEmpty ?? true)
            if let proto = mgr.protocolConfiguration as? NETunnelProviderProtocol {
                if !proto.includeAllNetworks
                    || proto.excludeAPNs
                    || proto.excludeCellularServices
                    || proto.excludeLocalNetworks
                    || !proto.enforceRoutes {
                    proto.includeAllNetworks = true
                    proto.excludeAPNs = false
                    proto.excludeCellularServices = false
                    proto.excludeLocalNetworks = false
                    proto.enforceRoutes = true
                    mgr.protocolConfiguration = proto
                    needsSave = true
                }
            }
            if needsSave {
                mgr.isEnabled = true
                mgr.isOnDemandEnabled = true
                let connectRule = NEOnDemandRuleConnect()
                connectRule.interfaceTypeMatch = .any
                mgr.onDemandRules = [connectRule]
                try await mgr.saveToPreferences()
                try await mgr.loadFromPreferences()
            }

            try mgr.connection.startVPNTunnel()
            self.vpnStatus = mgr.connection.status
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func resetKillSwitch() {
        policy.killSwitchEngaged = false
        savePolicy()
        sendTunnelCommand("reset_killswitch")
        CertGuardStore.shared.updateStatus { $0.killSwitchEngaged = false }
        #if os(iOS)
        ThreatActivityController.endAll()
        #endif
        refreshFromStore()
    }

    // MARK: - Active Network Audit

    /// Runs once automatically shortly after launch so the user does not have to tap "Audit Now".
    func runAutoAuditIfNeeded() async {
        guard !hasRunAutoAudit else { return }
        hasRunAutoAudit = true
        await runNetworkAudit()
    }

    /// Fallback for when the tunnel extension could not start the Live Activity itself:
    /// raise/update it whenever the app becomes active while a recent attack exists.
    func syncThreatActivityIfNeeded() {
        #if os(iOS)
        let recentAttack = events.first { $0.isAttack && Date().timeIntervalSince($0.timestamp) < 600 }
        let halted = policy.killSwitchEngaged || runtimeStatus.killSwitchEngaged
        if lastKnownHalted && !halted {
            lastKnownHalted = false
            lastRestoreAt = Date()
            ThreatActivityController.updateRestoredAndEnd(after: 3)
            return
        }
        lastKnownHalted = halted
        if let recentAttack {
            // If the kill switch was just released by a network switch, don't overwrite the
            // restored activity with the old red halted state.
            if !halted, let lastRestoreAt, Date().timeIntervalSince(lastRestoreAt) < 15 {
                return
            }
            ThreatActivityController.raise(
                for: recentAttack,
                blockedCount: runtimeStatus.blockedAttacks,
                networkHalted: halted
            )
        } else {
            Task { await ThreatActivityController.deduplicateAndUpdate() }
        }
        #endif
    }

    func runNetworkAudit() async {
        guard !isAuditing else { return }
        isAuditing = true
        defer { isAuditing = false }

        let results = await performNetworkAudit()
        self.auditResults = results
        refreshFromStore()

        if let threat = results.first(where: { !$0.analysis.isSafe && !$0.analysis.isInconclusive }) {
            let threatKind = threat.analysis.threatKind ?? .untrustedCertificate
            let isCVE = threatKind.isCVE2026114015
            if isCVE {
                policy.killSwitchEngaged = true
                savePolicy()
                sendTunnelCommand("halt_network")
                CertGuardStore.shared.updateStatus { $0.killSwitchEngaged = true }
            }

            // In-app/auto audit results are shown in the UI + Live Activity only;
            // do not post a separate local notification for them.
            #if os(iOS)
            let event = SecurityEvent(
                id: UUID(),
                timestamp: Date(),
                host: threat.host,
                port: 443,
                remoteIP: threat.remoteIP,
                tlsVersion: threat.tlsVersion,
                threatKind: threatKind,
                severity: threat.analysis.severity,
                action: isCVE ? .killSwitchTriggered : .alertedOnly,
                summary: threat.analysis.summary,
                detail: threat.analysis.detail,
                certificates: threat.analysis.certificates
            )
            ThreatActivityController.raise(
                for: event,
                blockedCount: runtimeStatus.blockedAttacks,
                networkHalted: isCVE || policy.killSwitchEngaged
            )
            #endif
            refreshFromStore()
        }
    }

    private func performNetworkAudit() async -> [NetworkAuditTargetResult] {
        if vpnStatus == .connected,
           let session = manager?.connection as? NETunnelProviderSession {
            let response = await sendProviderMessage(session, Data("audit".utf8))
            if let response,
               let payloads = try? JSONDecoder().decode([AuditResultPayload].self, from: response) {
                return payloads.map { item in
                    let analysis = ChainAnalysisResult(
                        isSafe: item.isSafe,
                        isInconclusive: item.isInconclusive,
                        threatKind: item.threatKind,
                        severity: item.severity,
                        summary: item.summary,
                        detail: item.detail,
                        certificates: item.certificates
                    )
                    return NetworkAuditTargetResult(
                        host: item.host,
                        remoteIP: item.remoteIP,
                        tlsVersion: item.tlsVersion,
                        analysis: analysis,
                        durationMs: item.durationMs
                    )
                }
            }
        }
        return await NetworkAuditEngine.runAudit(policy: policy)
    }

    private func sendProviderMessage(_ session: NETunnelProviderSession, _ data: Data) async -> Data? {
        await withCheckedContinuation { continuation in
            do {
                try session.sendProviderMessage(data) { response in
                    continuation.resume(returning: response)
                }
            } catch {
                continuation.resume(returning: nil)
            }
        }
    }

    // MARK: - Policy & Events

    func savePolicy() {
        CertGuardStore.shared.savePolicy(policy)
        sendTunnelCommand("reload_policy")
    }

    func addAllowlistDomain(_ raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty, !policy.allowlistedDomains.contains(trimmed) else { return }
        policy.allowlistedDomains.append(trimmed)
        savePolicy()
        sendTunnelCommand("clear_cache")
    }

    func removeAllowlistDomains(at offsets: IndexSet) {
        policy.allowlistedDomains.remove(atOffsets: offsets)
        savePolicy()
        sendTunnelCommand("clear_cache")
    }

    func clearLogs() {
        CertGuardStore.shared.clearEvents()
        events = []
    }

    func exportLogsURL() -> URL? {
        guard let data = CertGuardStore.shared.exportEventsJSON() else { return nil }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("CertGuard-Logs-\(Int(Date().timeIntervalSince1970)).json")
        do {
            try data.write(to: url, options: .atomic)
            return url
        } catch {
            return nil
        }
    }

    // MARK: - Notifications

    func checkNotificationStatus() async {
        let settings = await UNUserNotificationCenter.current().notificationSettings()
        notificationGranted = settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional
    }

    func requestNotificationPermission() async {
        let center = UNUserNotificationCenter.current()
        if let granted = try? await center.requestAuthorization(options: [.alert, .sound, .badge]) {
            notificationGranted = granted
        }
    }

    func sendTestNotification() async {
        await requestNotificationPermission()
        let content = UNMutableNotificationContent()
        content.title = CertGuardLocalization.string("notification.test.title", comment: "")
        content.body = CertGuardLocalization.string("notification.test.body", comment: "")
        content.sound = .default
        let req = UNNotificationRequest(identifier: "certguard-test-\(UUID().uuidString)", content: content, trigger: nil)
        try? await UNUserNotificationCenter.current().add(req)
    }

    // MARK: - Internal

    func refreshFromStore() {
        runtimeStatus = CertGuardStore.shared.loadStatus()
        events = CertGuardStore.shared.loadEvents()
        let storedPolicy = CertGuardStore.shared.loadPolicy()
        let engaged = storedPolicy.killSwitchEngaged || runtimeStatus.killSwitchEngaged
        if engaged != policy.killSwitchEngaged {
            policy.killSwitchEngaged = engaged
        }
        if lastKnownHalted && !engaged {
            // Kill switch was released (network switch): update the Live Activity to the
            // restored state, then dismiss it after a few seconds.
            lastRestoreAt = Date()
            #if os(iOS)
            ThreatActivityController.updateRestoredAndEnd(after: 3)
            #endif
        }
        lastKnownHalted = engaged
    }

    private func sendTunnelCommand(_ command: String) {
        guard let session = manager?.connection as? NETunnelProviderSession,
              vpnStatus == .connected else { return }
        try? session.sendProviderMessage(Data(command.utf8)) { _ in }
    }

    private func setupNotificationObserver() {
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let self, let conn = notification.object as? NEVPNConnection else { return }
            Task { @MainActor in
                self.vpnStatus = conn.status
                self.refreshFromStore()
                if conn.status == .connected {
                    await self.runNetworkAudit()
                }
            }
        }
    }

    private func startPolling() {
        refreshTimer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.refreshFromStore()
            }
        }
    }

    /// Re-runs the network audit periodically while the app is in the foreground.
    private func startAuditTimer() {
        auditTimer = Timer.scheduledTimer(withTimeInterval: 300, repeats: true) { [weak self] _ in
            Task { @MainActor in
                await self?.runNetworkAudit()
            }
        }
    }

    /// Detects Wi-Fi / cellular changes and re-audits immediately so a newly joined hostile
    /// network is inspected without waiting for the next periodic audit.
    private func startPathMonitor() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            let interfaces = path.availableInterfaces
                .map { "\($0.name):\(Self.interfaceTypeName($0.type))" }
                .sorted()
                .joined(separator: ",")
            let status: String
            switch path.status {
            case .satisfied: status = "satisfied"
            case .unsatisfied: status = "unsatisfied"
            case .requiresConnection: status = "requiresConnection"
            @unknown default: status = "unknown"
            }
            let signature = "\(status)|\(interfaces)"

            Task { @MainActor in
                guard let self else { return }
                let isFirst = self.lastPathSignature.isEmpty
                guard self.lastPathSignature != signature else { return }
                self.lastPathSignature = signature
                if !isFirst {
                    self.hasRunAutoAudit = false
                    await self.runAutoAuditIfNeeded()
                }
            }
        }
        monitor.start(queue: pathMonitorQueue)
        pathMonitor = monitor
    }

    private nonisolated static func interfaceTypeName(_ type: Network.NWInterface.InterfaceType) -> String {
        switch type {
        case .wifi: return "wifi"
        case .cellular: return "cellular"
        case .wiredEthernet: return "wired"
        case .loopback: return "loopback"
        case .other: return "other"
        @unknown default: return "unknown"
        }
    }
}
