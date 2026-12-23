import SwiftUI

struct LogsView: View {
    @EnvironmentObject var vm: CertGuardViewModel
    @State private var onlyAttacks = true
    @State private var exportURL: URL?

    private var displayedEvents: [SecurityEvent] {
        onlyAttacks ? vm.attackEvents : vm.events
    }

    var body: some View {
        NavigationStack {
            Group {
                if displayedEvents.isEmpty {
                    ContentUnavailableView(
                        CertGuardLocalization.string("logs.empty.title", comment: ""),
                        systemImage: "checkmark.shield",
                        description: Text(CertGuardLocalization.string("logs.empty.subtitle", comment: ""))
                    )
                } else {
                    List(displayedEvents) { event in
                        NavigationLink(value: event) {
                            eventRow(event)
                        }
                    }
                    #if os(iOS)
                    .listStyle(.insetGrouped)
                    #endif
                }
            }
            .navigationTitle(CertGuardLocalization.string("logs.title", comment: ""))
            .navigationDestination(for: SecurityEvent.self) { event in
                EventDetailView(event: event)
            }
            .toolbar {
                ToolbarItem(placement: .automatic) {
                    Picker("", selection: $onlyAttacks) {
                        Text(CertGuardLocalization.string("logs.filter.attacks", comment: "")).tag(true)
                        Text(CertGuardLocalization.string("logs.filter.all", comment: "")).tag(false)
                    }
                    .pickerStyle(.segmented)
                    .frame(width: 150)
                }
                ToolbarItemGroup(placement: .primaryAction) {
                    if let url = vm.exportLogsURL(), !vm.events.isEmpty {
                        ShareLink(item: url) {
                            Image(systemName: "square.and.arrow.up")
                        }
                    }
                    if !vm.events.isEmpty {
                        Button(role: .destructive) {
                            vm.clearLogs()
                        } label: {
                            Image(systemName: "trash")
                        }
                    }
                }
            }
        }
    }

    private func eventRow(_ event: SecurityEvent) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Circle()
                    .fill(severityColor(event.severity))
                    .frame(width: 8, height: 8)
                Text(event.host)
                    .font(.headline)
                    .lineLimit(1)
                Spacer()
                Text(event.timestamp, style: .time)
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            Text(event.threatKind.localizedTitle)
                .font(.subheadline.weight(.medium))
                .foregroundStyle(severityColor(event.severity))
            HStack(spacing: 8) {
                Text("\(event.tlsVersion) · \(event.remoteIP)")
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                Spacer()
                Text(actionBadge(event.action))
                    .font(.caption2.bold())
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(severityColor(event.severity).opacity(0.15), in: Capsule())
                    .foregroundStyle(severityColor(event.severity))
            }
        }
        .padding(.vertical, 4)
    }

    private func severityColor(_ severity: ThreatSeverity) -> Color {
        switch severity {
        case .critical: return .red
        case .high: return .orange
        case .medium: return .yellow
        case .info: return .green
        }
    }

    private func actionBadge(_ action: EnforcementAction) -> String {
        switch action {
        case .blocked: return CertGuardLocalization.string("action.blocked", comment: "")
        case .killSwitchTriggered: return CertGuardLocalization.string("action.killswitch", comment: "")
        case .alertedOnly: return CertGuardLocalization.string("action.alerted", comment: "")
        case .allowed: return CertGuardLocalization.string("action.allowed", comment: "")
        }
    }
}

struct EventDetailView: View {
    let event: SecurityEvent

    var body: some View {
        List {
            Section(CertGuardLocalization.string("detail.section.overview", comment: "")) {
                LabeledContent(CertGuardLocalization.string("detail.host", comment: ""), value: "\(event.host):\(event.port)")
                LabeledContent(CertGuardLocalization.string("detail.ip", comment: ""), value: event.remoteIP)
                LabeledContent(CertGuardLocalization.string("detail.tls", comment: ""), value: event.tlsVersion)
                LabeledContent(CertGuardLocalization.string("detail.threat", comment: ""), value: event.threatKind.localizedTitle)
                LabeledContent(CertGuardLocalization.string("detail.severity", comment: ""), value: event.severity.displayTitle)
                LabeledContent(CertGuardLocalization.string("detail.time", comment: ""), value: event.timestamp.formatted(date: .abbreviated, time: .standard))
            }

            Section(CertGuardLocalization.string("detail.section.analysis", comment: "")) {
                Text(event.detail)
                    .font(.footnote.monospaced())
                    .textSelection(.enabled)
            }

            if !event.certificates.isEmpty {
                Section(CertGuardLocalization.string("detail.section.certs", comment: "")) {
                    Text(CertGuardLocalization.string("detail.cert.trust_note", comment: ""))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    ForEach(event.certificates) { cert in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(String(
                                    format: CertGuardLocalization.string("detail.cert.index", comment: ""),
                                    cert.index
                                ))
                                .font(.headline.monospaced())
                                Spacer()
                                Text(cert.appleSecurityParseable
                                     ? CertGuardLocalization.string("detail.cert.parseable.ok", comment: "")
                                     : CertGuardLocalization.string("detail.cert.parseable.rejected", comment: ""))
                                    .font(.caption2.bold())
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(
                                        (cert.appleSecurityParseable ? Color.blue : Color.red).opacity(0.18),
                                        in: Capsule()
                                    )
                                    .foregroundStyle(cert.appleSecurityParseable ? .blue : .red)
                            }
                            Text(String(
                                format: CertGuardLocalization.string("detail.cert.subject", comment: ""),
                                cert.subject
                            ))
                            .font(.caption)
                            Text(String(
                                format: CertGuardLocalization.string("detail.cert.issuer", comment: ""),
                                cert.issuer
                            ))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            if let isCA = cert.isCA {
                                Text(String(
                                    format: CertGuardLocalization.string("detail.cert.basic_constraints", comment: ""),
                                    isCA ? "TRUE" : "FALSE"
                                ))
                                .font(.caption.monospaced())
                                .foregroundStyle(cert.index > 0 && !isCA ? .red : .secondary)
                            }
                            if !cert.sanDNSNames.isEmpty {
                                Text(String(
                                    format: CertGuardLocalization.string("detail.cert.san", comment: ""),
                                    cert.sanDNSNames.prefix(4).joined(separator: ", ")
                                ))
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                            }
                            Text(String(
                                format: CertGuardLocalization.string("detail.cert.sha256", comment: ""),
                                cert.sha256
                            ))
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
        }
        .navigationTitle(event.host)
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }
}
