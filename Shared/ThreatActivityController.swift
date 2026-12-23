import Foundation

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
        if let content {
            await keep.update(content)
        }
    }

    /// Called right after "Network Restored": update the Live Activity to the restored
    /// state, then dismiss it a few seconds later.
    static func updateRestoredAndEnd(after delay: TimeInterval = 3) {
        serialLock.lock()
        let previous = lastTask
        let task = Task.detached {
            _ = await previous?.value
            let restoredLabel = CertGuardLocalization.string("liveactivity.network_restored", comment: "")
            logger.info("updateRestoredAndEnd activities=\(Activity<ThreatActivityAttributes>.activities.count)")
            let restoredBody = CertGuardLocalization.string("notification.network.restored.body", comment: "")
            for activity in Activity<ThreatActivityAttributes>.activities {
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
            for activity in Activity<ThreatActivityAttributes>.activities {
                await activity.end(nil, dismissalPolicy: .immediate)
            }
        }
        lastTask = task
        serialLock.unlock()
    }

    static func endAll(dismissImmediately: Bool = true) {
        Task {
            for activity in Activity<ThreatActivityAttributes>.activities {
                await activity.end(nil, dismissalPolicy: dismissImmediately ? .immediate : .default)
            }
        }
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
