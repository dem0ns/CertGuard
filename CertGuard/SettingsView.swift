import SwiftUI
import UserNotifications
#if os(iOS)
import UIKit
#endif

struct SettingsView: View {
    @EnvironmentObject var vm: CertGuardViewModel
    @State private var newDomain = ""

    private func notificationRow(_ title: String, _ status: UNNotificationSetting) -> some View {
        let key = status == .notSupported ? "settings.notification.unavailable"
            : (status == .enabled ? "common.enabled" : "common.disabled")
        return LabeledContent(CertGuardLocalization.string(title)) {
            Text(CertGuardLocalization.string(key))
                .foregroundStyle(status == .enabled ? Color.green : (status == .disabled ? .orange : .secondary))
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section(CertGuardLocalization.string("settings.section.response", comment: "")) {
                    Toggle(CertGuardLocalization.string("settings.block_on_threat", comment: ""), isOn: $vm.policy.blockOnThreat)
                    Toggle(CertGuardLocalization.string("settings.kill_switch", comment: ""), isOn: $vm.policy.enableKillSwitchOnCritical)
                    Toggle(CertGuardLocalization.string("settings.notify", comment: ""), isOn: $vm.policy.notifyOnThreat)
                    Toggle(CertGuardLocalization.string("settings.log_safe", comment: ""), isOn: $vm.policy.logSafeConnections)
                    Toggle(CertGuardLocalization.string("settings.aggressive_mode", comment: ""), isOn: $vm.policy.aggressiveMode)
                }

                Section(CertGuardLocalization.string("settings.section.rules", comment: "")) {
                    Toggle(CertGuardLocalization.string("settings.rule.malformed_leaf", comment: ""), isOn: $vm.policy.detectMalformedLeaf)
                    Toggle(CertGuardLocalization.string("settings.rule.chain_shift", comment: ""), isOn: $vm.policy.detectChainShift)
                    Toggle(CertGuardLocalization.string("settings.rule.untrusted_ca", comment: ""), isOn: $vm.policy.detectUntrustedCA)
                }

                Section(CertGuardLocalization.string("settings.section.notifications", comment: "")) {
                    HStack {
                        Text(CertGuardLocalization.string("settings.notification.status", comment: ""))
                        Spacer()
                        Text(vm.notificationGranted
                             ? CertGuardLocalization.string("common.enabled", comment: "")
                             : CertGuardLocalization.string("common.disabled", comment: ""))
                            .foregroundStyle(vm.notificationGranted ? .green : .orange)
                    }
                    notificationRow("settings.notification.time_sensitive", vm.timeSensitiveSetting)
                    #if os(iOS)
                    notificationRow("settings.notification.critical", vm.criticalAlertSetting)
                    if vm.notificationGranted && vm.criticalAlertSetting == .disabled {
                        Button(CertGuardLocalization.string("settings.notification.request_critical")) {
                            Task { await vm.requestNotificationPermission(critical: true) }
                        }
                    }
                    if vm.criticalAlertSetting != .enabled {
                        Text(CertGuardLocalization.string("settings.notification.time_sensitive.hint"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    if let url = URL(string: UIApplication.openNotificationSettingsURLString) {
                        Link(CertGuardLocalization.string("settings.notification.open"), destination: url)
                    }
                    #endif
                    notificationRow("settings.notification.sound", vm.soundEnabled ? .enabled : .disabled)
                    Button(CertGuardLocalization.string("settings.notification.test", comment: "")) {
                        Task { await vm.sendTestNotification() }
                    }
                }

                Section(CertGuardLocalization.string("settings.section.allowlist", comment: "")) {
                    HStack {
                        TextField(CertGuardLocalization.string("settings.allowlist.placeholder", comment: ""), text: $newDomain)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                            .autocorrectionDisabled()
                        Button(CertGuardLocalization.string("common.add", comment: "")) {
                            vm.addAllowlistDomain(newDomain)
                            newDomain = ""
                        }
                        .disabled(newDomain.trimmingCharacters(in: .whitespaces).isEmpty)
                    }

                    ForEach(vm.policy.allowlistedDomains, id: \.self) { domain in
                        Text(domain).font(.body.monospaced())
                    }
                    .onDelete { offsets in
                        vm.removeAllowlistDomains(at: offsets)
                    }
                }

                Section(CertGuardLocalization.string("settings.section.about", comment: "")) {
                    if let url = URL(string: CertGuardConstants.privacyPolicyURL) {
                        Link(CertGuardLocalization.string("settings.privacy_policy", comment: ""), destination: url)
                    }
                    LabeledContent(
                        CertGuardLocalization.string("settings.version", comment: ""),
                        value: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.0.0"
                    )
                }
            }
            .navigationTitle(CertGuardLocalization.string("settings.title", comment: ""))
            .onChange(of: vm.policy) { old, new in
                // Ignore changes made by the tunnel and explicit allowlist edits.
                var previous = old
                previous.killSwitchEngaged = new.killSwitchEngaged
                previous.haltNetworkSignature = new.haltNetworkSignature
                previous.allowlistedDomains = new.allowlistedDomains
                if previous != new { vm.savePolicy() }
            }
        }
    }
}
