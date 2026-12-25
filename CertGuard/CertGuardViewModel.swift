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
    @Published private(set) var isUpdatingVPN = true
    @Published var isAuditing: Bool = false
    @Published var errorMessage: String?
    @Published var notificationGranted: Bool = false
    @Published private(set) var timeSensitiveSetting: UNNotificationSetting = .notSupported
    @Published private(set) var criticalAlertSetting: UNNotificationSetting = .notSupported
    @Published private(set) var soundEnabled = false

    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var refreshTimer: Timer?
    private var auditTimer: Timer?
    private var pathMonitor: NWPathMonitor?
    private let pathMonitorQueue = DispatchQueue(label: "fun.suse.certguard.app.path", qos: .utility)
    private var hasReceivedPath = false
    private var auditGeneration = 0
    private var scheduledAudit: Task<Void, Never>?
    private var lastKnownHalted = false
    private var lastRestoreAt: Date?
    private var pendingRestoreSince: Date?
    private var lastRaisedEventID: UUID?
    private var lastRaisedAsHalted: Bool = false

    init() {
        setupNotificationObserver()
        Task {
            await loadVPNManager()
            isUpdatingVPN = false
            await checkNotificationStatus()
            if !notificationGranted {
                await requestNotificationPermission()
            }
            syncThreatActivityIfNeeded()
            await runNetworkAudit()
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
        scheduledAudit?.cancel()
    }

    var isProtected: Bool {
        vpnStatus == .connected
    }

    // A persisted halt can outlive the VPN. It cannot block packets once disconnected.
    var isNetworkHalted: Bool {
        policy.killSwitchEngaged && (isProtected || vpnStatus == .reasserting)
    }

    var isTransitioning: Bool {
        isUpdatingVPN || vpnStatus == .connecting || vpnStatus == .disconnecting || vpnStatus == .reasserting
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
                // Migrate legacy includeAllNetworks / enforceRoutes profiles when disconnected
                // so upgraded users do not hit the iOS NECP / PPQ network deadlock.
                if existing.connection.status == .disconnected,
                   let proto = existing.protocolConfiguration as? NETunnelProviderProtocol,
                   proto.includeAllNetworks
                    || !proto.excludeAPNs
                    || !proto.excludeCellularServices
                    || proto.excludeLocalNetworks
                    || proto.enforceRoutes {
                    proto.includeAllNetworks = false
                    proto.excludeAPNs = true
                    proto.excludeCellularServices = true
                    proto.excludeLocalNetworks = false
                    proto.enforceRoutes = false
                    existing.protocolConfiguration = proto
                    try? await existing.saveToPreferences()
                }
            } else {
                self.manager = nil
                self.vpnStatus = .disconnected
            }
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func toggleProtection(enable: Bool) async {
        // Recheck the requested action after an alert or an on-demand reconnect.
        guard !isTransitioning, enable != isProtected else { return }
        isUpdatingVPN = true
        defer { isUpdatingVPN = false }
        errorMessage = nil
        if !enable {
            // Disable Connect On Demand first, otherwise the tunnel would immediately reconnect.
            if let mgr = manager, mgr.isOnDemandEnabled {
                mgr.isOnDemandEnabled = false
                do {
                    try await mgr.saveToPreferences()
                    try await mgr.loadFromPreferences()
                } catch {
                    await loadVPNManager()
                    self.errorMessage = error.localizedDescription
                    return
                }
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
                // Avoid includeAllNetworks + enforceRoutes: if the tunnel cannot start (e.g.
                // crash, app update, or PPQ verification), kernel NECP policies deadlock all
                // device traffic (including ppq.apple.com) and can persist even after uninstall
                // on iOS 27. Default routes in PacketTunnelProvider still capture app and LAN traffic.
                proto.includeAllNetworks = false
                proto.excludeAPNs = true
                proto.excludeCellularServices = true
                proto.excludeLocalNetworks = false
                proto.enforceRoutes = false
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
                if proto.includeAllNetworks
                    || !proto.excludeAPNs
                    || !proto.excludeCellularServices
                    || proto.excludeLocalNetworks
                    || proto.enforceRoutes {
                    proto.includeAllNetworks = false
                    proto.excludeAPNs = true
                    proto.excludeCellularServices = true
                    proto.excludeLocalNetworks = false
                    proto.enforceRoutes = false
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

            if mgr.connection.status == .disconnected || mgr.connection.status == .invalid {
                try mgr.connection.startVPNTunnel()
            }
            self.vpnStatus = mgr.connection.status
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }

    func resetKillSwitch(confirmedSignature: String) {
        invalidateAudit()
        let updated = CertGuardStore.shared.updatePolicy(fallback: policy) {
            guard $0.haltNetworkSignature == confirmedSignature else { return }
            $0.killSwitchEngaged = false
            $0.haltNetworkSignature = ""
        }
        guard !updated.killSwitchEngaged else {
            refreshFromStore()
            return
        }
        sendTunnelCommand("reload_policy")
        CertGuardStore.shared.updateStatus { $0.killSwitchEngaged = false }
        #if os(iOS)
        ThreatActivityController.endAll()
        #endif
        refreshFromStore()
    }

    // MARK: - Active Network Audit

    /// Reconciles the Live Activity with the actual live network state whenever the app
    /// becomes active or launches. The extension cannot update a Live Activity created by
    /// the app, so this must clear stale red states left over after a network switch.
    func syncThreatActivityIfNeeded() {
        #if os(iOS)
        // Reload fresh state: the app may have been suspended while the extension handled
        // the attack / network switch, so the in-memory arrays can be stale.
        events = CertGuardStore.shared.loadEvents()
        runtimeStatus = CertGuardStore.shared.loadStatus()
        let storedPolicy = CertGuardStore.shared.loadPolicy()
        policy.killSwitchEngaged = storedPolicy.killSwitchEngaged
        let halted = isNetworkHalted
        policy.haltNetworkSignature = storedPolicy.haltNetworkSignature

        let now = Date()
        let recentAttack = events.first { $0.isAttack && now.timeIntervalSince($0.timestamp) < 600 }
        let freshAttack = events.first {
            $0.isAttack && $0.action != .allowed && now.timeIntervalSince($0.timestamp) < 15
        }

        if halted {
            pendingRestoreSince = nil
            lastRestoreAt = nil
            lastKnownHalted = true
            if let latestAttack = events.first(where: { $0.isAttack }) ?? recentAttack {
                ThreatActivityController.raise(
                    for: latestAttack,
                    blockedCount: runtimeStatus.blockedAttacks,
                    networkHalted: true
                )
            }
            return
        }

        if storedPolicy.killSwitchEngaged {
            // A disconnected VPN cannot enforce the stored halt. Avoid claiming recovery.
            if !isTransitioning { ThreatActivityController.endAll() }
            return
        }
        let wasHalted = lastKnownHalted
        lastKnownHalted = false
        let recentlyRestored = lastRestoreAt.map { now.timeIntervalSince($0) < 15 } ?? false
        if wasHalted || recentlyRestored {
            if wasHalted { lastRestoreAt = now }
            ThreatActivityController.updateRestoredAndEnd(after: 3)
            return
        }

        if let freshAttack {
            // A normal (non-halt) block detected moments ago: show the red card briefly.
            ThreatActivityController.raise(
                for: freshAttack,
                blockedCount: runtimeStatus.blockedAttacks,
                networkHalted: false
            )
        } else {
            // Network is normal and there is no fresh attack: clear any stale red activity
            // left over from an earlier session or an extension detection.
            if recentAttack != nil {
                lastRestoreAt = now
            }
            ThreatActivityController.updateRestoredAndEnd(after: 3)
        }
        #endif
    }

    func runNetworkAudit() async {
        guard !isAuditing else { return }
        scheduledAudit?.cancel()
        scheduledAudit = nil
        let generation = auditGeneration
        isAuditing = true
        let results = await performNetworkAudit(generation: generation)
        guard generation == auditGeneration else { return }
        isAuditing = false
        self.auditResults = results
        refreshFromStore()

        // Only the provider can bind an emergency halt to the physical network
        // it probed. A late app command could otherwise halt the next network.
        let threats = results.filter { !$0.analysis.isSafe && !$0.analysis.isInconclusive }
        if let threat = threats.first(where: { $0.analysis.threatKind?.isCVE2026114015 == true }) ?? threats.first {
            let threatKind = threat.analysis.threatKind ?? .untrustedCertificate
            let didHalt = threatKind.isCVE2026114015 && isNetworkHalted

            // Also post a local notification here: an audit can be the FIRST place an attack
            // is detected (e.g. right after switching to a hostile Wi-Fi). The notification
            // identifier is deterministic so a concurrent extension detection collapses into
            // the same banner instead of being dropped as a duplicate.
            let event = SecurityEvent(
                id: UUID(),
                timestamp: Date(),
                host: threat.host,
                port: 443,
                remoteIP: threat.remoteIP,
                tlsVersion: threat.tlsVersion,
                threatKind: threatKind,
                severity: threat.analysis.severity,
                action: didHalt ? .killSwitchTriggered : .alertedOnly,
                summary: threat.analysis.summary,
                detail: threat.analysis.detail,
                certificates: threat.analysis.certificates
            )
            if policy.notifyOnThreat {
                ThreatNotification.post(event)
            }
            #if os(iOS)
            ThreatActivityController.raise(
                for: event,
                blockedCount: runtimeStatus.blockedAttacks,
                networkHalted: isNetworkHalted
            )
            #endif
            refreshFromStore()
        }
    }

    private func performNetworkAudit(generation: Int) async -> [NetworkAuditTargetResult] {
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
        guard generation == auditGeneration else { return [] }
        let results = await NetworkAuditEngine.runAudit(policy: policy, recordEvents: false)
        guard generation == auditGeneration else { return [] }
        NetworkAuditEngine.recordEvents(for: results)
        return results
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
        CertGuardStore.shared.updatePolicy { stored in
            var preferences = policy
            preferences.killSwitchEngaged = stored.killSwitchEngaged
            preferences.haltNetworkSignature = stored.haltNetworkSignature
            stored = preferences
        }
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
        timeSensitiveSetting = settings.timeSensitiveSetting
        criticalAlertSetting = settings.criticalAlertSetting
        soundEnabled = settings.soundSetting == .enabled
    }

    func requestNotificationPermission(critical: Bool = false) async {
        let center = UNUserNotificationCenter.current()
        var options: UNAuthorizationOptions = [.alert, .sound, .badge]
        if critical && criticalAlertSetting == .disabled { options.insert(.criticalAlert) }
        do {
            _ = try await center.requestAuthorization(options: options)
        } catch {
            errorMessage = error.localizedDescription
        }
        await checkNotificationStatus()
    }

    func sendTestNotification() async {
        await requestNotificationPermission()
        let content = UNMutableNotificationContent()
        content.title = CertGuardLocalization.string("notification.test.title", comment: "")
        content.body = CertGuardLocalization.string("notification.test.body", comment: "")
        content.sound = .default
        content.interruptionLevel = timeSensitiveSetting == .enabled ? .timeSensitive : .active
        content.relevanceScore = 1.0
        let req = UNNotificationRequest(identifier: "certguard-test-\(UUID().uuidString)", content: content, trigger: nil)
        try? await UNUserNotificationCenter.current().add(req)
    }

    // MARK: - Internal

    func refreshFromStore() {
        runtimeStatus = CertGuardStore.shared.loadStatus()
        events = CertGuardStore.shared.loadEvents()
        let storedPolicy = CertGuardStore.shared.loadPolicy()
        if storedPolicy.killSwitchEngaged != policy.killSwitchEngaged {
            policy.killSwitchEngaged = storedPolicy.killSwitchEngaged
        }
        let engaged = isNetworkHalted
        if policy.haltNetworkSignature != storedPolicy.haltNetworkSignature {
            policy.haltNetworkSignature = storedPolicy.haltNetworkSignature
        }
        // A transport handover can briefly disconnect the VPN without clearing its halt.
        if !engaged && storedPolicy.killSwitchEngaged {
            pendingRestoreSince = nil
            return
        }
        if lastKnownHalted && !engaged {
            // Debounce: the extension can briefly clear the halt while a network switch and a
            // fresh detection race each other. Only treat the halt as truly restored if it
            // stays released across consecutive polls; otherwise a brand-new threat set
            // would be torn down by the restored animation.
            if pendingRestoreSince == nil {
                pendingRestoreSince = Date()
                return
            }
            if let since = pendingRestoreSince, Date().timeIntervalSince(since) < 3 {
                return
            }
            pendingRestoreSince = nil
            lastKnownHalted = false
            // Kill switch was released (network switch): update the Live Activity to the
            // restored state, then dismiss it after a few seconds.
            lastRestoreAt = Date()
            #if os(iOS)
            ThreatActivityController.updateRestoredAndEnd(after: 3)
            #endif
            return
        }
        pendingRestoreSince = nil
        lastKnownHalted = engaged

        #if os(iOS)
        // While the app is active, raise/update the Live Activity from the main app process.
        // The tunnel extension cannot do it at all: ActivityKit rejects extension processes
        // ("App does not exist: fun.suse.CertGuard.PacketTunnel").
        let justRestored = lastRestoreAt.map { Date().timeIntervalSince($0) < 15 } ?? false
        if engaged || !justRestored,
           let fresh = events.first(where: {
               $0.isAttack && $0.action != .allowed && Date().timeIntervalSince($0.timestamp) < 15
           }) {
            let haltedForActivity = engaged
            if lastRaisedEventID != fresh.id || (haltedForActivity && !lastRaisedAsHalted) {
                lastRaisedEventID = fresh.id
                lastRaisedAsHalted = haltedForActivity
                ThreatActivityController.raise(
                    for: fresh,
                    blockedCount: runtimeStatus.blockedAttacks,
                    networkHalted: haltedForActivity
                )
            }
        }
        #endif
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
                guard self.manager?.connection === conn else { return }
                self.vpnStatus = conn.status
                if conn.status == .disconnected || conn.status == .connected {
                    self.syncThreatActivityIfNeeded()
                }
                self.refreshFromStore()
                self.invalidateAudit()
                if conn.status == .connected {
                    self.scheduleAudit()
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

    private func invalidateAudit() {
        auditGeneration &+= 1
        scheduledAudit?.cancel()
        scheduledAudit = nil
        isAuditing = false
        auditResults = []
    }

    private func scheduleAudit() {
        scheduledAudit?.cancel()
        scheduledAudit = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(500))
            guard !Task.isCancelled, let self else { return }
            self.scheduledAudit = nil
            await self.runNetworkAudit()
        }
    }

    private func startPathMonitor() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            Task { @MainActor in
                guard let self else { return }
                // Different Wi-Fi networks can have identical interface names.
                // Invalidate immediately, then coalesce the handover callbacks.
                guard self.hasReceivedPath else {
                    self.hasReceivedPath = true
                    return
                }
                self.invalidateAudit()
                if path.status == .satisfied {
                    self.scheduleAudit()
                }
            }
        }
        monitor.start(queue: pathMonitorQueue)
        pathMonitor = monitor
    }
}
