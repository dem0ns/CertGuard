import SwiftUI
import NetworkExtension

struct DashboardView: View {
    @EnvironmentObject var vm: CertGuardViewModel
    @State private var showResumeConfirm = false
    @State private var confirmedSignature = ""
    @State private var showDisableConfirm = false

    private func handleProtectionTap() {
        // Never let a single accidental tap disable protection, especially while the
        // emergency halt is active on a dangerous network. Starting protection is safe.
        if vm.isProtected {
            showDisableConfirm = true
        } else {
            Task { await vm.toggleProtection(enable: true) }
        }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 20) {
                    if vm.isNetworkHalted {
                        killSwitchBanner
                    }

                    shieldHeroCard

                    metricsRow

                    auditSection
                }
                .padding()
            }
            #if os(iOS)
            .background(Color(.systemGroupedBackground))
            #endif
            .navigationTitle(CertGuardLocalization.string("app.name", comment: ""))
            .alert(
                CertGuardLocalization.string("error.title", comment: ""),
                isPresented: Binding(
                    get: { vm.errorMessage != nil },
                    set: { if !$0 { vm.errorMessage = nil } }
                )
            ) {
                Button(CertGuardLocalization.string("common.ok", comment: ""), role: .cancel) {}
            } message: {
                Text(vm.errorMessage ?? "")
            }
        }
    }

    private var killSwitchBanner: some View {
        HStack(spacing: 12) {
            Image(systemName: "exclamationmark.octagon.fill")
                .font(.title2)
                .foregroundStyle(.white)
            VStack(alignment: .leading, spacing: 2) {
                Text(CertGuardLocalization.string("killswitch.banner.title", comment: ""))
                    .font(.headline)
                    .foregroundStyle(.white)
                Text(CertGuardLocalization.string("killswitch.banner.subtitle", comment: ""))
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.9))
            }
            Spacer()
            Button(CertGuardLocalization.string("killswitch.reset", comment: "")) {
                confirmedSignature = vm.policy.haltNetworkSignature
                showResumeConfirm = true
            }
            .buttonStyle(.borderedProminent)
            .tint(.white)
            .foregroundStyle(.red)
        }
        .padding()
        .background(Color.red.gradient, in: RoundedRectangle(cornerRadius: 16))
        .alert(
            CertGuardLocalization.string("confirm.resume.title", comment: ""),
            isPresented: $showResumeConfirm
        ) {
            Button(CertGuardLocalization.string("common.cancel", comment: ""), role: .cancel) {}
            Button(CertGuardLocalization.string("confirm.resume.action", comment: ""), role: .destructive) {
                vm.resetKillSwitch(confirmedSignature: confirmedSignature)
            }
        } message: {
            Text(CertGuardLocalization.string("confirm.resume.message", comment: ""))
        }
    }

    private var shieldHeroCard: some View {
        VStack(spacing: 18) {
            Button {
                handleProtectionTap()
            } label: {
                ZStack {
                    Circle()
                        .fill(shieldColor.opacity(0.15))
                        .frame(width: 148, height: 148)
                    Circle()
                        .strokeBorder(shieldColor.opacity(0.45), lineWidth: 2)
                        .frame(width: 126, height: 126)
                    Image(systemName: shieldSymbol)
                        .font(.system(size: 54, weight: .semibold))
                        .foregroundStyle(shieldColor.gradient)
                        .symbolEffect(.pulse, isActive: vm.isTransitioning)
                }
            }
            .buttonStyle(.plain)
            .disabled(vm.isTransitioning)

            VStack(spacing: 6) {
                Text(statusTitle)
                    .font(.title2.bold())
                Text(statusSubtitle)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }

            Button {
                handleProtectionTap()
            } label: {
                HStack {
                    if vm.isTransitioning {
                        ProgressView().tint(.white)
                    }
                    Text(vm.isProtected
                         ? CertGuardLocalization.string("shield.action.stop", comment: "")
                         : CertGuardLocalization.string("shield.action.start", comment: ""))
                        .font(.headline)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
            }
            .buttonStyle(.borderedProminent)
            .tint(vm.isProtected ? .red : Color("AccentColor"))
            .disabled(vm.isTransitioning)
        }
        .padding(22)
        .frame(maxWidth: .infinity)
        .background(cardBackground, in: RoundedRectangle(cornerRadius: 22))
        .alert(
            CertGuardLocalization.string("confirm.disable.title", comment: ""),
            isPresented: $showDisableConfirm
        ) {
            Button(CertGuardLocalization.string("common.cancel", comment: ""), role: .cancel) {}
            Button(CertGuardLocalization.string("confirm.disable.action", comment: ""), role: .destructive) {
                Task { await vm.toggleProtection(enable: false) }
            }
        } message: {
            Text(CertGuardLocalization.string("confirm.disable.message", comment: ""))
        }
    }

    private var metricsRow: some View {
        HStack(spacing: 12) {
            metricTile(
                title: CertGuardLocalization.string("metric.blocked", comment: ""),
                value: "\(vm.runtimeStatus.blockedAttacks)",
                icon: "hand.raised.fill",
                color: vm.runtimeStatus.blockedAttacks > 0 ? .red : .green
            )
            metricTile(
                title: CertGuardLocalization.string("metric.inspected", comment: ""),
                value: "\(vm.runtimeStatus.inspectedConnections)",
                icon: "waveform.path.ecg",
                color: .blue
            )
        }
    }

    private func metricTile(title: String, value: String, icon: String, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Image(systemName: icon)
                    .foregroundStyle(color)
                Spacer()
            }
            Text(value)
                .font(.title.bold().monospacedDigit())
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding()
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(cardBackground, in: RoundedRectangle(cornerRadius: 16))
    }

    private func auditIcon(_ analysis: ChainAnalysisResult) -> String {
        if analysis.isInconclusive { return "questionmark.circle.fill" }
        return analysis.isSafe ? "checkmark.circle.fill" : "exclamationmark.triangle.fill"
    }

    private func auditColor(_ analysis: ChainAnalysisResult) -> Color {
        if analysis.isInconclusive { return .orange }
        return analysis.isSafe ? .green : .red
    }

    private func auditStatusText(_ analysis: ChainAnalysisResult) -> String {
        if analysis.isInconclusive {
            return CertGuardLocalization.string("audit.inconclusive", comment: "")
        }
        return analysis.isSafe
            ? CertGuardLocalization.string("audit.safe", comment: "")
            : CertGuardLocalization.string("audit.threat", comment: "")
    }

    private var auditSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(CertGuardLocalization.string("audit.title", comment: ""))
                        .font(.headline)
                    Text(CertGuardLocalization.string("audit.subtitle", comment: ""))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    Task { await vm.runNetworkAudit() }
                } label: {
                    if vm.isAuditing {
                        ProgressView()
                    } else {
                        Label(CertGuardLocalization.string("audit.run", comment: ""), systemImage: "dot.radiowaves.left.and.right")
                            .font(.subheadline.weight(.semibold))
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(vm.isAuditing)
            }

            if !vm.auditResults.isEmpty {
                Divider()
                VStack(spacing: 10) {
                    ForEach(vm.auditResults) { item in
                        HStack(spacing: 10) {
                            Image(systemName: auditIcon(item.analysis))
                                .foregroundStyle(auditColor(item.analysis))
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.host)
                                    .font(.subheadline.weight(.medium))
                                Text("\(item.tlsVersion) · \(item.remoteIP) · \(item.durationMs)ms")
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(auditStatusText(item.analysis))
                                .font(.caption.bold())
                                .padding(.horizontal, 8)
                                .padding(.vertical, 4)
                                .background(
                                    auditColor(item.analysis).opacity(0.15),
                                    in: Capsule()
                                )
                                .foregroundStyle(auditColor(item.analysis))
                        }
                    }
                }
            }
        }
        .padding()
        .background(cardBackground, in: RoundedRectangle(cornerRadius: 18))
    }

    private var cardBackground: Color {
        #if os(macOS)
        return Color(nsColor: .controlBackgroundColor)
        #else
        return Color(.secondarySystemGroupedBackground)
        #endif
    }

    private var shieldColor: Color {
        if vm.isNetworkHalted { return .red }
        switch vm.vpnStatus {
        case .connected: return .green
        case .connecting, .reasserting: return .orange
        default: return .gray
        }
    }

    private var shieldSymbol: String {
        if vm.isNetworkHalted { return "exclamationmark.shield.fill" }
        return vm.isProtected ? "checkmark.shield.fill" : "shield.slash.fill"
    }

    private var statusTitle: String {
        if vm.isNetworkHalted {
            return CertGuardLocalization.string("status.killswitch", comment: "")
        }
        switch vm.vpnStatus {
        case .connected: return CertGuardLocalization.string("status.protected", comment: "")
        case .connecting, .reasserting: return CertGuardLocalization.string("status.connecting", comment: "")
        case .disconnecting: return CertGuardLocalization.string("status.disconnecting", comment: "")
        default: return CertGuardLocalization.string("status.unprotected", comment: "")
        }
    }

    private var statusSubtitle: String {
        if vm.isNetworkHalted {
            return CertGuardLocalization.string("killswitch.banner.subtitle", comment: "")
        }
        if vm.isProtected {
            return CertGuardLocalization.string("status.protected.subtitle", comment: "")
        }
        return CertGuardLocalization.string("status.unprotected.subtitle", comment: "")
    }
}
