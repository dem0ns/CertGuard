import Foundation

#if os(iOS) && canImport(ActivityKit)
import ActivityKit

/// Shared ActivityKit attributes for CertGuard's threat Live Activity.
/// Compiled into the app, the packet-tunnel extension, and the widget extension.
struct ThreatActivityAttributes: ActivityAttributes {
    struct ContentState: Codable, Hashable {
        var host: String
        var shortHost: String
        var threatTitle: String
        var summary: String
        var severityText: String
        var actionText: String
        var occurredAt: Date
        var blockedCount: Int
        var haltText: String? = nil
        var isRestored: Bool? = nil
    }

    var startedAt: Date
}
#endif
