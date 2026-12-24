import SwiftUI
import UserNotifications

@main
struct CertGuardApp: App {
    @StateObject private var vm = CertGuardViewModel()
    @Environment(\.scenePhase) private var scenePhase

    init() {
        UNUserNotificationCenter.current().delegate = ForegroundNotificationDelegate.shared
    }

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(vm)
                .onChange(of: scenePhase) { _, phase in
                    if phase == .active {
                        vm.syncThreatActivityIfNeeded()
                        Task { await vm.checkNotificationStatus() }
                    }
                }
        }
    }
}

final class ForegroundNotificationDelegate: NSObject, UNUserNotificationCenterDelegate {
    static let shared = ForegroundNotificationDelegate()

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound, .list])
    }
}

struct ContentView: View {
    @EnvironmentObject var vm: CertGuardViewModel

    var body: some View {
        TabView {
            DashboardView()
                .tabItem {
                    Label(CertGuardLocalization.string("tab.shield", comment: ""), systemImage: "checkmark.shield.fill")
                }

            LogsView()
                .tabItem {
                    Label(CertGuardLocalization.string("tab.logs", comment: ""), systemImage: "list.bullet.rectangle.portrait")
                }
                .badge(vm.attackEvents.count)

            SettingsView()
                .tabItem {
                    Label(CertGuardLocalization.string("tab.settings", comment: ""), systemImage: "slider.horizontal.3")
                }
        }
        .tint(Color("AccentColor"))
        #if os(iOS)
        .sensoryFeedback(.error, trigger: vm.isNetworkHalted) { wasHalted, isHalted in
            !wasHalted && isHalted && vm.policy.notifyOnThreat
        }
        #endif
    }
}
