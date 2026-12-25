import Foundation

struct VerificationOutcome {
    let blocked: Bool
    let reason: String?
    let remoteIP: String?
    let isInconclusive: Bool
    let analysis: ChainAnalysisResult?

    init(
        blocked: Bool,
        reason: String?,
        remoteIP: String?,
        isInconclusive: Bool = false,
        analysis: ChainAnalysisResult? = nil
    ) {
        self.blocked = blocked
        self.reason = reason
        self.remoteIP = remoteIP
        self.isInconclusive = isInconclusive
        self.analysis = analysis
    }
}

/// Runs raw TLS certificate-chain verification off the packet engine queue, deduplicates
/// concurrent probes for the same destination, caches verdicts briefly, and records
/// forensic events / notifications / kill-switch transitions.
final class HostVerifier {
    // Only raw probes and chain analysis run off the engine queue. All verdicts,
    // callbacks and side effects are committed serially with path changes.
    private let engineQueue: DispatchQueue
    private let workers = OperationQueue()
    private struct CacheEntry {
        let expires: Date
        let outcome: VerificationOutcome
    }

    private var cache: [String: CacheEntry] = [:]
    private var pending: [String: [(VerificationOutcome) -> Void]] = [:]
    private var epoch: UInt64 = 0
    private var lastNotificationTime: [String: Date] = [:]
    var onThreatDetected: ((SecurityEvent, String) -> Void)?
    var onKillSwitch: (() -> Void)?
    var isCurrentNetwork: (() -> Bool)?

    init(engineQueue: DispatchQueue) {
        self.engineQueue = engineQueue
        workers.name = "fun.suse.certguard.verify"
        workers.qualityOfService = .userInitiated
        workers.maxConcurrentOperationCount = 16
    }

    func networkChanged() {
        lastNotificationTime.removeAll()
        clearCache()
    }

    func clearCache() {
        epoch &+= 1
        workers.cancelAllOperations()
        cache.removeAll()
        let old = pending
        pending.removeAll()
        // Policy reloads can also invalidate pending probes on still-open flows.
        for callback in old.values.joined() {
            callback(VerificationOutcome(blocked: true, reason: "invalidated", remoteIP: nil))
        }
    }

    func recordPassiveOutcome(host: String, port: UInt16, connectIP: String, outcome: VerificationOutcome) {
        guard !host.isEmpty, !outcome.blocked, !outcome.isInconclusive else { return }
        let key = "\(host.lowercased()):\(port):\(connectIP.lowercased())"
        cache[key] = CacheEntry(expires: Date().addingTimeInterval(300), outcome: outcome)
    }

    func verify(
        host: String,
        port: UInt16,
        connectIP: String,
        policy: GuardPolicy,
        completion: @escaping (VerificationOutcome) -> Void
    ) {
        let key = "\(host.lowercased()):\(port):\(connectIP.lowercased())"
        let currentEpoch = epoch
        if let cached = cache[key], cached.expires > Date() {
            completion(cached.outcome)
            return
        }
        if pending[key] != nil {
            pending[key]?.append(completion)
            return
        }
        pending[key] = [completion]
        workers.addOperation { [weak self] in
            let probe = TLSHandshakeInspector.probeRawCertificates(
                host: host, port: port, timeoutSeconds: 5, connectHost: connectIP
            )
            let analysis = TLSHandshakeInspector.analyze(probe: probe, policy: policy)
            self?.engineQueue.async { [weak self] in
                guard let self, self.epoch == currentEpoch else { return }
                guard self.isCurrentNetwork?() == true else {
                    self.clearCache()
                    return
                }
                let callbacks = self.pending.removeValue(forKey: key) ?? []
                CertGuardStore.shared.updateStatus { $0.inspectedConnections += 1 }
                let outcome = self.handleAnalysis(
                    host: host, port: port, remoteIP: probe.remoteIP,
                    tlsVersion: probe.tlsVersion, analysis: analysis, policy: policy
                )
                let ttl: TimeInterval = analysis.isInconclusive ? 30 : (analysis.isSafe ? 300 : 60)
                self.cache[key] = CacheEntry(expires: Date().addingTimeInterval(ttl), outcome: outcome)
                for callback in callbacks { callback(outcome) }
            }
        }
    }

    func handleAnalysis(
        host: String,
        port: UInt16,
        remoteIP: String,
        tlsVersion: String,
        analysis: ChainAnalysisResult,
        policy: GuardPolicy
    ) -> VerificationOutcome {
        if analysis.isSafe {
            if policy.logSafeConnections && !analysis.certificates.isEmpty {
                let event = makeEvent(
                    host: host,
                    port: port,
                    remoteIP: remoteIP,
                    tlsVersion: tlsVersion,
                    kind: .auditPassed,
                    severity: .info,
                    action: .allowed,
                    analysis: analysis
                )
                CertGuardStore.shared.appendEvent(event)
            }
            return VerificationOutcome(blocked: false, reason: nil, remoteIP: remoteIP)
        }

        if analysis.isInconclusive {
            // Fail open on inconclusive probes (e.g. WeChat mmtls, custom game protocols, mTLS, HRR)
            // unless the network is already halted by a confirmed attack.
            let blocked = policy.killSwitchEngaged
            return VerificationOutcome(
                blocked: blocked,
                reason: blocked ? ThreatKind.inspectionFailed.rawValue : nil,
                remoteIP: blocked ? nil : remoteIP,
                isInconclusive: true,
                analysis: analysis
            )
        }

        let threatKind = analysis.threatKind ?? .untrustedCertificate
        let triggerKillSwitch = threatKind.isCVE2026114015
            || (policy.enableKillSwitchOnCritical && analysis.severity == .critical)
        let action: EnforcementAction
        if triggerKillSwitch {
            action = .killSwitchTriggered
        } else if policy.blockOnThreat {
            action = .blocked
        } else {
            action = .alertedOnly
        }

        let event = makeEvent(
            host: host,
            port: port,
            remoteIP: remoteIP,
            tlsVersion: tlsVersion,
            kind: threatKind,
            severity: analysis.severity,
            action: action,
            analysis: analysis
        )
        recordThreat(event, triggerKillSwitch: triggerKillSwitch)

        if triggerKillSwitch {
            onKillSwitch?()
        } else if policy.blockOnThreat {
            onThreatDetected?(event, host)
        }
        if policy.notifyOnThreat { postNotification(event) }

        let blocked = policy.blockOnThreat || triggerKillSwitch
        return VerificationOutcome(
            blocked: blocked,
            reason: blocked ? event.threatKind.rawValue : nil,
            remoteIP: blocked ? nil : remoteIP
        )
    }

    private func makeEvent(
        host: String,
        port: UInt16,
        remoteIP: String,
        tlsVersion: String,
        kind: ThreatKind,
        severity: ThreatSeverity,
        action: EnforcementAction,
        analysis: ChainAnalysisResult
    ) -> SecurityEvent {
        SecurityEvent(
            id: UUID(),
            timestamp: Date(),
            host: host,
            port: port,
            remoteIP: remoteIP,
            tlsVersion: tlsVersion,
            threatKind: kind,
            severity: severity,
            action: action,
            summary: analysis.summary,
            detail: analysis.detail,
            certificates: analysis.certificates
        )
    }

    private func recordThreat(_ event: SecurityEvent, triggerKillSwitch: Bool) {
        CertGuardStore.shared.appendEvent(event)
        CertGuardStore.shared.updateStatus { status in
            status.blockedAttacks += 1
            status.lastThreatHost = event.host
            status.lastThreatTime = event.timestamp
            if triggerKillSwitch {
                status.killSwitchEngaged = true
            }
        }
        #if os(iOS)
        let blockedCount = CertGuardStore.shared.loadStatus().blockedAttacks
        ThreatActivityController.raise(for: event, blockedCount: blockedCount, networkHalted: triggerKillSwitch)
        #endif
    }

    private func postNotification(_ event: SecurityEvent) {
        let key = "\(event.host):\(event.threatKind.rawValue)"
        if let last = lastNotificationTime[key], Date().timeIntervalSince(last) < 15 {
            return
        }
        lastNotificationTime[key] = Date()

        ThreatNotification.post(event)
    }
}
