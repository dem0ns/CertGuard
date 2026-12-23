import Foundation
import UserNotifications
import os.log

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
    private let logger = Logger(subsystem: CertGuardConstants.tunnelBundleID, category: "Verifier")
    private let verifyQueue = DispatchQueue(label: "fun.suse.certguard.verify", qos: .userInitiated)
    private let lock = NSLock()

    private enum Verdict {
        case safe(remoteIP: String)
        case threat(event: SecurityEvent, remoteIP: String)
        case inconclusive
    }

    private struct CacheEntry {
        let verifiedAt: Date
        let ttl: TimeInterval
        let outcome: VerificationOutcome
        let verdict: Verdict

        func isFresh() -> Bool {
            Date().timeIntervalSince(verifiedAt) < ttl
        }
    }

    private var cache: [String: CacheEntry] = [:]
    private var pending: [String: [(VerificationOutcome) -> Void]] = [:]
    private var epoch: UInt64 = 0
    private var lastNotificationTime: [String: Date] = [:]

    /// Fired when a host is confirmed malicious and blocked (engine cuts existing flows to that host).
    var onThreatDetected: ((SecurityEvent, String) -> Void)?
    /// Fired when the emergency kill switch engages (engine cuts every non-allowlisted flow).
    var onKillSwitch: (() -> Void)?

    func networkChanged() {
        lock.lock()
        epoch &+= 1
        cache.removeAll()
        lastNotificationTime.removeAll()
        lock.unlock()
    }

    func clearCache() {
        lock.lock()
        epoch &+= 1
        cache.removeAll()
        lock.unlock()
    }

    /// Completion callbacks are invoked on the verifier's private queue.
    func verify(
        host: String,
        port: UInt16,
        connectIP: String,
        policy: GuardPolicy,
        completion: @escaping (VerificationOutcome) -> Void
    ) {
        let key = "\(host.lowercased()):\(port):\(connectIP.lowercased())"

        lock.lock()
        let currentEpoch = epoch
        if let cached = cache[key], cached.isFresh() {
            lock.unlock()
            completion(cached.outcome)
            return
        }
        if pending[key] != nil {
            pending[key]?.append(completion)
            lock.unlock()
            return
        }
        pending[key] = [completion]
        lock.unlock()

        verifyQueue.async { [weak self] in
            guard let self else { return }
            let result = self.performVerification(
                host: host,
                port: port,
                connectIP: connectIP,
                policy: policy
            )

            self.lock.lock()
            let callbacks = self.pending.removeValue(forKey: key) ?? []
            // Only cache if the network path did not change while probing.
            if self.epoch == currentEpoch {
                self.cache[key] = CacheEntry(
                    verifiedAt: Date(),
                    ttl: result.ttl,
                    outcome: result.outcome,
                    verdict: result.verdict
                )
            }
            self.lock.unlock()

            for callback in callbacks {
                callback(result.outcome)
            }
        }
    }

    private struct ProbeResult {
        let outcome: VerificationOutcome
        let verdict: Verdict
        let ttl: TimeInterval
    }

    private func performVerification(
        host: String,
        port: UInt16,
        connectIP: String,
        policy: GuardPolicy
    ) -> ProbeResult {
        CertGuardStore.shared.updateStatus { $0.inspectedConnections += 1 }

        let probeStart = Date()
        let probe = TLSHandshakeInspector.probeRawCertificates(
            host: host,
            port: port,
            timeoutSeconds: 5,
            connectHost: connectIP
        )
        let analysis = TLSHandshakeInspector.analyze(probe: probe, policy: policy)
        let remoteIP = probe.remoteIP

        if analysis.isInconclusive {
            let elapsedMs = Int(Date().timeIntervalSince(probeStart) * 1000)
            logger.info("Probe inconclusive for \(host, privacy: .public) (\(connectIP, privacy: .public)) tls=\(probe.tlsVersion, privacy: .public) err=\(probe.error ?? "nil", privacy: .public) elapsed=\(elapsedMs)ms")
            // Do not record a threat event yet: an unreachable destination is not an attack.
            // The tunnel engine decides based on whether the real upstream connection succeeded
            // (upstream reachable + probe failed = evasive/attack; both failed = normal network error).
            let blocked = policy.blockOnThreat
            return ProbeResult(
                outcome: VerificationOutcome(
                    blocked: blocked,
                    reason: blocked ? ThreatKind.inspectionFailed.rawValue : nil,
                    remoteIP: blocked ? nil : remoteIP,
                    isInconclusive: true,
                    analysis: analysis
                ),
                verdict: .inconclusive,
                ttl: 5
            )
        }

        if analysis.isSafe {
            if policy.logSafeConnections && !analysis.certificates.isEmpty {
                let event = makeEvent(
                    host: host,
                    port: port,
                    remoteIP: remoteIP,
                    tlsVersion: probe.tlsVersion,
                    kind: .auditPassed,
                    severity: .info,
                    action: .allowed,
                    analysis: analysis
                )
                CertGuardStore.shared.appendEvent(event)
            }
            return ProbeResult(
                outcome: VerificationOutcome(blocked: false, reason: nil, remoteIP: remoteIP),
                verdict: .safe(remoteIP: remoteIP),
                ttl: 300
            )
        }

        // Confirmed threat.
        let threatKind = analysis.threatKind ?? .untrustedCertificate
        // CVE-2026-114015 detections always halt all network traffic immediately;
        // other critical detections follow the user's kill-switch preference.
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
            tlsVersion: probe.tlsVersion,
            kind: threatKind,
            severity: analysis.severity,
            action: action,
            analysis: analysis
        )
        recordThreat(event, triggerKillSwitch: triggerKillSwitch)

        if triggerKillSwitch {
            var updated = policy
            updated.killSwitchEngaged = true
            CertGuardStore.shared.savePolicy(updated)
            onKillSwitch?()
        } else if policy.blockOnThreat {
            onThreatDetected?(event, host)
        }
        if policy.notifyOnThreat { postNotification(event) }

        let blocked = policy.blockOnThreat || triggerKillSwitch
        return ProbeResult(
            outcome: VerificationOutcome(
                blocked: blocked,
                reason: blocked ? event.threatKind.rawValue : nil,
                remoteIP: blocked ? nil : remoteIP
            ),
            verdict: .threat(event: event, remoteIP: remoteIP),
            ttl: 60
        )
    }

    /// Evaluates a certificate chain extracted passively from the real TLS 1.2 handshake
    /// (no extra probe connection) and records events / notifications / kill switch identically.
    func handlePassiveAnalysis(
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
            let blocked = policy.blockOnThreat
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
            var updated = policy
            updated.killSwitchEngaged = true
            CertGuardStore.shared.savePolicy(updated)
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
        lock.lock()
        if let last = lastNotificationTime[key], Date().timeIntervalSince(last) < 15 {
            lock.unlock()
            return
        }
        lastNotificationTime[key] = Date()
        lock.unlock()

        let content = UNMutableNotificationContent()
        if event.action == .killSwitchTriggered && event.threatKind.isCVE2026114015 {
            content.title = CertGuardLocalization.string("notification.cve.halted.title", comment: "")
            content.subtitle = event.host
            content.body = CertGuardLocalization.string("notification.cve.halted.body", comment: "")
        } else {
            content.title = CertGuardLocalization.string("notification.threat.title", comment: "")
            content.subtitle = event.threatKind.localizedTitle
            content.body = event.summary
        }
        content.sound = .default
        content.interruptionLevel = .timeSensitive
        content.categoryIdentifier = CertGuardConstants.notificationCategoryID

        let request = UNNotificationRequest(
            identifier: "certguard-\(event.id.uuidString)",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request)
    }
}
