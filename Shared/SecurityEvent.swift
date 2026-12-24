import Foundation
import Darwin

enum ThreatSeverity: String, Codable, CaseIterable {
    case critical
    case high
    case medium
    case info

    var displayTitle: String {
        switch self {
        case .critical: return CertGuardLocalization.string("severity.critical", comment: "")
        case .high: return CertGuardLocalization.string("severity.high", comment: "")
        case .medium: return CertGuardLocalization.string("severity.medium", comment: "")
        case .info: return CertGuardLocalization.string("severity.info", comment: "")
        }
    }
}

enum ThreatKind: String, Codable, CaseIterable {
    case malformedLeafCVE2026114015 = "cve_2026_114015_malformed_leaf"
    case chainShiftDualLeaf = "cve_2026_114015_chain_shift"
    case issuerChainBroken = "issuer_chain_broken"
    case sniMismatch = "sni_mismatch"
    case untrustedCertificate = "untrusted_certificate"
    case killSwitchBlocked = "kill_switch_blocked"
    case inspectionFailed = "inspection_failed"
    case auditPassed = "audit_passed"

    var isCVE2026114015: Bool {
        self == .malformedLeafCVE2026114015 || self == .chainShiftDualLeaf
    }

    var localizedTitle: String {
        switch self {
        case .malformedLeafCVE2026114015:
            return CertGuardLocalization.string("threat.malformed_leaf.title", comment: "")
        case .chainShiftDualLeaf:
            return CertGuardLocalization.string("threat.chain_shift.title", comment: "")
        case .issuerChainBroken:
            return CertGuardLocalization.string("threat.issuer_broken.title", comment: "")
        case .sniMismatch:
            return CertGuardLocalization.string("threat.sni_mismatch.title", comment: "")
        case .untrustedCertificate:
            return CertGuardLocalization.string("threat.untrusted.title", comment: "")
        case .killSwitchBlocked:
            return CertGuardLocalization.string("threat.kill_switch.title", comment: "")
        case .inspectionFailed:
            return CertGuardLocalization.string("threat.inspection_failed.title", comment: "")
        case .auditPassed:
            return CertGuardLocalization.string("threat.audit_passed.title", comment: "")
        }
    }
}

enum EnforcementAction: String, Codable {
    case blocked
    case killSwitchTriggered
    case alertedOnly
    case allowed
}

struct CertificateSummary: Codable, Hashable, Identifiable {
    var id: Int { index }
    let index: Int
    let byteLength: Int
    let sha256: String
    let appleSecurityParseable: Bool
    let subject: String
    let issuer: String
    let isCA: Bool?
    let sanDNSNames: [String]
    let parseNote: String?
}

struct SecurityEvent: Codable, Identifiable, Hashable {
    let id: UUID
    let timestamp: Date
    let host: String
    let port: UInt16
    let remoteIP: String
    let tlsVersion: String
    let threatKind: ThreatKind
    let severity: ThreatSeverity
    let action: EnforcementAction
    let summary: String
    let detail: String
    let certificates: [CertificateSummary]

    var isAttack: Bool {
        threatKind != .auditPassed
    }
}

struct GuardPolicy: Codable, Equatable {
    var blockOnThreat: Bool = true
    var enableKillSwitchOnCritical: Bool = false
    var detectMalformedLeaf: Bool = true
    var detectChainShift: Bool = true
    var detectUntrustedCA: Bool = true
    var notifyOnThreat: Bool = true
    var logSafeConnections: Bool = false
    var allowlistedDomains: [String] = []
    var killSwitchEngaged: Bool = false
    /// Network interface/address signature where the halt was engaged. Persisted so a
    /// concurrent path update on the same network can never release a fresh halt.
    var haltNetworkSignature: String = ""
    /// Aggressive low-latency mode: stream upstream responses to the client while certificate
    /// verification is still running instead of buffering them until the verdict arrives.
    var aggressiveMode: Bool = false

    init() {}

    private enum CodingKeys: String, CodingKey {
        case blockOnThreat
        case enableKillSwitchOnCritical
        case detectMalformedLeaf
        case detectChainShift
        case detectUntrustedCA
        case notifyOnThreat
        case logSafeConnections
        case allowlistedDomains
        case killSwitchEngaged
        case haltNetworkSignature
        case aggressiveMode
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        blockOnThreat = try container.decodeIfPresent(Bool.self, forKey: .blockOnThreat) ?? true
        enableKillSwitchOnCritical = try container.decodeIfPresent(Bool.self, forKey: .enableKillSwitchOnCritical) ?? false
        detectMalformedLeaf = try container.decodeIfPresent(Bool.self, forKey: .detectMalformedLeaf) ?? true
        detectChainShift = try container.decodeIfPresent(Bool.self, forKey: .detectChainShift) ?? true
        detectUntrustedCA = try container.decodeIfPresent(Bool.self, forKey: .detectUntrustedCA) ?? true
        notifyOnThreat = try container.decodeIfPresent(Bool.self, forKey: .notifyOnThreat) ?? true
        logSafeConnections = try container.decodeIfPresent(Bool.self, forKey: .logSafeConnections) ?? false
        allowlistedDomains = try container.decodeIfPresent([String].self, forKey: .allowlistedDomains) ?? []
        killSwitchEngaged = try container.decodeIfPresent(Bool.self, forKey: .killSwitchEngaged) ?? false
        haltNetworkSignature = try container.decodeIfPresent(String.self, forKey: .haltNetworkSignature) ?? ""
        aggressiveMode = try container.decodeIfPresent(Bool.self, forKey: .aggressiveMode) ?? false
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(blockOnThreat, forKey: .blockOnThreat)
        try container.encode(enableKillSwitchOnCritical, forKey: .enableKillSwitchOnCritical)
        try container.encode(detectMalformedLeaf, forKey: .detectMalformedLeaf)
        try container.encode(detectChainShift, forKey: .detectChainShift)
        try container.encode(detectUntrustedCA, forKey: .detectUntrustedCA)
        try container.encode(notifyOnThreat, forKey: .notifyOnThreat)
        try container.encode(logSafeConnections, forKey: .logSafeConnections)
        try container.encode(allowlistedDomains, forKey: .allowlistedDomains)
        try container.encode(killSwitchEngaged, forKey: .killSwitchEngaged)
        try container.encode(haltNetworkSignature, forKey: .haltNetworkSignature)
        try container.encode(aggressiveMode, forKey: .aggressiveMode)
    }

    /// A transient disconnect cannot release a halt. Bind legacy unscoped
    /// halts to the first usable network, then release only on a different one.
    mutating func reconcileHalt(on network: String) {
        guard killSwitchEngaged, !network.isEmpty else { return }
        if haltNetworkSignature.isEmpty {
            haltNetworkSignature = network
        } else if haltNetworkSignature != network {
            killSwitchEngaged = false
            haltNetworkSignature = ""
        }
    }

    func isAllowlisted(host: String) -> Bool {
        let lower = host.lowercased()
        return allowlistedDomains.contains { rule in
            let r = rule.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !r.isEmpty else { return false }
            if r.hasPrefix("*.") {
                let suffix = String(r.dropFirst(1))
                return lower.hasSuffix(suffix) || lower == String(r.dropFirst(2))
            }
            return lower == r
        }
    }
}

struct TunnelRuntimeStatus: Codable, Equatable {
    var isRunning: Bool = false
    var startedAt: Date?
    var inspectedConnections: Int = 0
    var blockedAttacks: Int = 0
    var lastThreatHost: String?
    var lastThreatTime: Date?
    var killSwitchEngaged: Bool = false
    var activeProxyPort: UInt16 = CertGuardConstants.proxyListenPort
}

final class CertGuardStore {
    static let shared = CertGuardStore()

    private let queue = DispatchQueue(label: "fun.suse.certguard.store", qos: .utility)
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    private init() {
        encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
    }

    var containerURL: URL {
        if let sharedURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: CertGuardConstants.appGroupID
        ) {
            return sharedURL
        }
        return FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
    }

    private func fileURL(_ name: String) -> URL {
        containerURL.appendingPathComponent(name)
    }

    // MARK: - Policy

    func loadPolicy() -> GuardPolicy {
        queue.sync {
            let url = fileURL(CertGuardConstants.policyFileName)
            guard let data = try? Data(contentsOf: url),
                  let policy = try? decoder.decode(GuardPolicy.self, from: data) else {
                return GuardPolicy()
            }
            return policy
        }
    }

    // Both processes replace the JSON atomically. Lock a stable sibling inode so
    // a settings write cannot restore an old network halt (or erase a new one).
    private func withWriteLock(_ url: URL, _ body: () -> Void) {
        let fd = open(url.path + ".lock", O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return }
        defer { close(fd) }
        while flock(fd, LOCK_EX) != 0 {
            if errno != EINTR { return }
        }
        body()
    }

    @discardableResult
    func updatePolicy(fallback: GuardPolicy = GuardPolicy(), _ mutate: (inout GuardPolicy) -> Void) -> GuardPolicy {
        queue.sync {
            let url = fileURL(CertGuardConstants.policyFileName)
            var current = fallback
            withWriteLock(url) {
                do {
                    if FileManager.default.fileExists(atPath: url.path) {
                        current = try decoder.decode(GuardPolicy.self, from: Data(contentsOf: url))
                    }
                    var updated = current
                    mutate(&updated)
                    try encoder.encode(updated).write(to: url, options: .atomic)
                    current = updated
                } catch {
                    NSLog("CertGuard policy update failed: %@", error.localizedDescription)
                }
            }
            return current
        }
    }

    // MARK: - Runtime Status

    func loadStatus() -> TunnelRuntimeStatus {
        queue.sync {
            let url = fileURL(CertGuardConstants.statusFileName)
            guard let data = try? Data(contentsOf: url),
                  let status = try? decoder.decode(TunnelRuntimeStatus.self, from: data) else {
                return TunnelRuntimeStatus()
            }
            return status
        }
    }

    func updateStatus(_ mutate: (inout TunnelRuntimeStatus) -> Void) {
        queue.sync {
            let url = fileURL(CertGuardConstants.statusFileName)
            withWriteLock(url) {
                var current = TunnelRuntimeStatus()
                if let data = try? Data(contentsOf: url),
                   let decoded = try? decoder.decode(TunnelRuntimeStatus.self, from: data) {
                    current = decoded
                }
                mutate(&current)
                if let data = try? encoder.encode(current) {
                    try? data.write(to: url, options: .atomic)
                }
            }
        }
    }

    // MARK: - Events

    func loadEvents() -> [SecurityEvent] {
        queue.sync {
            let url = fileURL(CertGuardConstants.eventsFileName)
            guard let data = try? Data(contentsOf: url),
                  let events = try? decoder.decode([SecurityEvent].self, from: data) else {
                return []
            }
            return events
        }
    }

    func appendEvent(_ event: SecurityEvent) {
        queue.sync {
            let url = fileURL(CertGuardConstants.eventsFileName)
            withWriteLock(url) {
                var events: [SecurityEvent] = []
                if let data = try? Data(contentsOf: url),
                   let decoded = try? decoder.decode([SecurityEvent].self, from: data) {
                    events = decoded
                }
                events.insert(event, at: 0)
                if events.count > CertGuardConstants.maxStoredEvents {
                    events = Array(events.prefix(CertGuardConstants.maxStoredEvents))
                }
                if let data = try? encoder.encode(events) {
                    try? data.write(to: url, options: .atomic)
                }
            }
        }
    }

    func clearEvents() {
        queue.sync {
            let url = fileURL(CertGuardConstants.eventsFileName)
            withWriteLock(url) {
                try? FileManager.default.removeItem(at: url)
            }
        }
    }

    func exportEventsJSON() -> Data? {
        let events = loadEvents()
        let pretty = JSONEncoder()
        pretty.outputFormatting = [.prettyPrinted, .sortedKeys]
        pretty.dateEncodingStrategy = .iso8601
        return try? pretty.encode(events)
    }
}
