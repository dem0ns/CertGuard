import Foundation
import UserNotifications

#if os(iOS) && canImport(ActivityKit)
import ActivityKit
import os.log

/// Raises (starts or updates) a single CertGuard Live Activity whenever a threat is detected.
enum ThreatActivityController {
    private static let logger = Logger(subsystem: CertGuardConstants.tunnelBundleID, category: "LiveActivity")
    private static let serialLock = NSLock()
    private static var lastTask: Task<Void, Never>?

    static func raise(for event: SecurityEvent, blockedCount: Int, networkHalted: Bool = false) {
        // Live Activity has very little horizontal room: never put the hostname/domain in it.
        let sanitizedSummary = event.host.isEmpty
            ? event.summary
            : event.summary.replacingOccurrences(of: event.host, with: "…")
        let state = ThreatActivityAttributes.ContentState(
            host: "",
            shortHost: "",
            threatTitle: event.threatKind.localizedTitle,
            summary: sanitizedSummary,
            severityText: event.severity.displayTitle,
            actionText: actionLabel(for: event.action),
            occurredAt: event.timestamp,
            blockedCount: blockedCount,
            haltText: networkHalted ? CertGuardLocalization.string("liveactivity.network_halted", comment: "") : nil,
            isRestored: false
        )
        let content = ActivityContent(
            state: state,
            staleDate: Date().addingTimeInterval(600)
        )

        // Serialize requests so rapid/concurrent threats cannot create multiple Live Activities.
        serialLock.lock()
        let previous = lastTask
        let task = Task.detached {
            _ = await previous?.value
            await performRaise(content: content)
        }
        lastTask = task
        serialLock.unlock()

        // A normal blocked threat (no emergency halt) should not leave a red Live Activity
        // on screen forever. Auto-dismiss it unless a halt or a newer attack takes over.
        if !networkHalted {
            let raisedAt = event.timestamp
            Task.detached {
                try? await Task.sleep(nanoseconds: 20_000_000_000)
                for activity in Activity<ThreatActivityAttributes>.activities {
                    let state = activity.content.state
                    if state.isRestored != true,
                       state.haltText == nil,
                       state.occurredAt <= raisedAt {
                        await activity.end(nil, dismissalPolicy: .immediate)
                    }
                }
            }
        }
    }

    /// Collapse duplicate activities down to the single most recent one and update it.
    static func deduplicateAndUpdate(content: ActivityContent<ThreatActivityAttributes.ContentState>? = nil) async {
        let activities = Activity<ThreatActivityAttributes>.activities
        guard !activities.isEmpty else { return }
        let sorted = activities.sorted { lhs, rhs in
            let left = lhs.content.state.occurredAt
            let right = rhs.content.state.occurredAt
            return left > right
        }
        let keep = sorted[0]
        for duplicate in sorted.dropFirst() {
            await duplicate.end(nil, dismissalPolicy: .immediate)
        }
        if let content, content.state.occurredAt >= keep.content.state.occurredAt {
            await keep.update(content)
        }
    }

    /// Called right after "Network Restored": update the Live Activity to the restored
    /// state, then dismiss it a few seconds later. Only activities that existed BEFORE
    /// the restore began are touched; a newer threat activity raised while the restore
    /// delay is running must never be overwritten or ended.
    static func updateRestoredAndEnd(after delay: TimeInterval = 3) {
        let restoreStartedAt = Date()
        serialLock.lock()
        let previous = lastTask
        let task = Task.detached {
            _ = await previous?.value
            let restoredLabel = CertGuardLocalization.string("liveactivity.network_restored", comment: "")
            let restoredBody = CertGuardLocalization.string("notification.network.restored.body", comment: "")
            let candidates = Activity<ThreatActivityAttributes>.activities.filter {
                $0.content.state.occurredAt <= restoreStartedAt
            }
            logger.info("updateRestoredAndEnd candidates=\(candidates.count) total=\(Activity<ThreatActivityAttributes>.activities.count)")
            for activity in candidates {
                var state = activity.content.state
                state.haltText = nil
                state.threatTitle = restoredLabel
                state.actionText = restoredLabel
                state.summary = restoredBody
                state.isRestored = true
                let content = ActivityContent(state: state, staleDate: nil)
                await activity.update(content)
            }
            if delay > 0 {
                try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
            }
            // Re-read the live list: only end activities that are still in the restored
            // state and predate the restore. A fresh threat (isRestored == false) survives.
            for activity in Activity<ThreatActivityAttributes>.activities {
                let state = activity.content.state
                if state.isRestored == true, state.occurredAt <= restoreStartedAt {
                    await activity.end(nil, dismissalPolicy: .immediate)
                }
            }
        }
        lastTask = task
        serialLock.unlock()
    }

    static func endAll(dismissImmediately: Bool = true) {
        serialLock.lock()
        let previous = lastTask
        let task = Task.detached {
            _ = await previous?.value
            for activity in Activity<ThreatActivityAttributes>.activities {
                await activity.end(nil, dismissalPolicy: dismissImmediately ? .immediate : .default)
            }
        }
        lastTask = task
        serialLock.unlock()
    }

    private static func performRaise(content: ActivityContent<ThreatActivityAttributes.ContentState>) async {
        let authorization = ActivityAuthorizationInfo()
        guard authorization.areActivitiesEnabled else {
            logger.info("Live Activities are disabled in Settings")
            return
        }

        let existing = Activity<ThreatActivityAttributes>.activities
        if !existing.isEmpty {
            await deduplicateAndUpdate(content: content)
            logger.info("Live Activity updated (\(existing.count) active before dedupe)")
            return
        }

        do {
            let activity = try Activity.request(
                attributes: ThreatActivityAttributes(startedAt: Date()),
                content: content,
                pushType: nil
            )
            logger.info("Live Activity started (\(activity.id))")
        } catch {
            logger.error("Failed to start Live Activity: \(error.localizedDescription)")
            // Retry once against the in-flight activity list in case a peer process started one concurrently.
            if !Activity<ThreatActivityAttributes>.activities.isEmpty {
                await deduplicateAndUpdate(content: content)
            }
        }
    }

    private static func shortenedHost(_ host: String) -> String {
        if host.count <= 14 { return host }
        return String(host.prefix(13)) + "…"
    }

    private static func actionLabel(for action: EnforcementAction) -> String {
        // One status word in Live Activity: "Blocked" / "已阻断".
        switch action {
        case .blocked, .killSwitchTriggered, .alertedOnly:
            return CertGuardLocalization.string("action.blocked", comment: "")
        case .allowed:
            return CertGuardLocalization.string("action.allowed", comment: "")
        }
    }
}
#endif

/// The tunnel can post alerts without waking the containing app. Only a real
/// network halt may use Critical Alerts, and only with system authorization.
enum ThreatNotification {
    static func post(_ event: SecurityEvent) {
        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { settings in
            guard settings.authorizationStatus == .authorized ||
                    settings.authorizationStatus == .provisional else { return }
            let halted = event.action == .killSwitchTriggered
            let content = UNMutableNotificationContent()
            if halted {
                content.title = CertGuardLocalization.string("notification.cve.halted.title")
                content.subtitle = event.host
                content.body = CertGuardLocalization.string(event.threatKind.isCVE2026114015
                    ? "notification.cve.halted.body" : "notification.halted.body")
            } else {
                content.title = CertGuardLocalization.string("notification.threat.title")
                content.subtitle = event.threatKind.localizedTitle
                content.body = event.summary
            }
            content.relevanceScore = 1
            content.threadIdentifier = "certguard-threats"
            content.categoryIdentifier = CertGuardConstants.notificationCategoryID
            let identifier = "certguard-threat-\(event.threatKind.rawValue)-\(event.host.lowercased())"
            let critical = halted && settings.criticalAlertSetting == .enabled
            let regularLevel: UNNotificationInterruptionLevel = settings.timeSensitiveSetting == .enabled
                ? .timeSensitive : .active
            content.interruptionLevel = critical ? .critical : regularLevel
            content.sound = critical ? .defaultCritical : .default
            let request = UNNotificationRequest(identifier: identifier, content: content, trigger: nil)
            center.add(request) { error in
                // App and extension provisioning may differ. If the privileged
                // request is rejected, submit a regular alert with the same ID.
                guard error != nil, critical,
                      let fallback = request.content.mutableCopy() as? UNMutableNotificationContent else { return }
                fallback.interruptionLevel = regularLevel
                fallback.sound = .default
                center.add(UNNotificationRequest(identifier: identifier, content: fallback, trigger: nil))
            }
        }
    }
}
