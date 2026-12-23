import Foundation
#if os(macOS)
import Security
#endif

enum CertGuardConstants {
    #if os(macOS)
    /// Resolve the team-prefixed macOS App Group from our own entitlements instead of
    /// hardcoding a Development Team ID in source.
    private static func resolveMacAppGroupID() -> String {
        if let task = SecTaskCreateFromSelf(nil),
           let value = SecTaskCopyValueForEntitlement(task, "com.apple.security.application-groups" as CFString, nil),
           let groups = value as? [String],
           let match = groups.first(where: { $0.hasSuffix("group.fun.suse.certguard") }) {
            return match
        }
        return "group.fun.suse.certguard"
    }
    static let appGroupID = resolveMacAppGroupID()
    #else
    static let appGroupID = "group.fun.suse.certguard"
    #endif
    static let appBundleID = "fun.suse.CertGuard"
    static let tunnelBundleID = "fun.suse.CertGuard.PacketTunnel"
    static var tunnelLocalizedDescription: String {
        CertGuardLocalization.string("tunnel.localized_description", comment: "")
    }

    static let proxyListenHost = "127.0.0.1"
    static let proxyListenPort: UInt16 = 18443

    static let eventsFileName = "security_events.json"
    static let policyFileName = "guard_policy.json"
    static let statusFileName = "tunnel_status.json"

    static let maxStoredEvents = 500
    static let notificationCategoryID = "CERTGUARD_THREAT_ALERT"
    static let privacyPolicyURL = "https://suse.fun/cg-7k9v3m2x/privacy.html"
}
