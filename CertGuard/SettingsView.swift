import SwiftUI

struct SettingsView: View {
    @EnvironmentObject var vm: CertGuardViewModel
    @State private var newDomain = ""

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
            .onChange(of: vm.policy) { _, _ in
                vm.savePolicy()
            }
        }
    }
}
