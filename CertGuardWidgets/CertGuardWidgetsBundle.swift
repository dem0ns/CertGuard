import SwiftUI
import WidgetKit
import ActivityKit

@main
struct CertGuardWidgetsBundle: WidgetBundle {
    var body: some Widget {
        ThreatLiveActivityWidget()
    }
}

struct ThreatLiveActivityWidget: Widget {
    private func accent(_ state: ThreatActivityAttributes.ContentState) -> Color {
        state.isRestored == true ? .green : .red
    }
    private func symbol(_ state: ThreatActivityAttributes.ContentState) -> String {
        state.isRestored == true ? "checkmark.shield.fill" : "exclamationmark.shield.fill"
    }

    var body: some WidgetConfiguration {
        ActivityConfiguration(for: ThreatActivityAttributes.self) { context in
            ThreatLockScreenView(state: context.state)
                .activityBackgroundTint(context.state.isRestored == true ? Color(red: 0.02, green: 0.25, blue: 0.10) : Color(red: 0.30, green: 0.02, blue: 0.02))
                .activitySystemActionForegroundColor(.white)
        } dynamicIsland: { context in
            DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    HStack(spacing: 6) {
                        Image(systemName: symbol(context.state))
                            .foregroundStyle(accent(context.state))
                        Text("CertGuard")
                            .font(.caption.bold())
                    }
                }
                DynamicIslandExpandedRegion(.trailing) {
                    Text(context.state.severityText)
                        .font(.caption2.bold())
                        .foregroundStyle(accent(context.state))
                }
                DynamicIslandExpandedRegion(.bottom) {
                    VStack(alignment: .leading, spacing: 5) {
                        Text(context.state.threatTitle)
                            .font(.headline)
                            .lineLimit(2)
                        HStack(spacing: 6) {
                            Spacer()
                            Text(context.state.actionText)
                                .font(.caption2.bold())
                                .foregroundStyle(accent(context.state))
                        }
                        if let haltText = context.state.haltText {
                            Text(haltText)
                                .font(.caption.bold())
                                .foregroundStyle(accent(context.state))
                        }
                        HStack {
                            Text(context.state.occurredAt, style: .time)
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                            Spacer()
                            Text("×\(context.state.blockedCount)")
                                .font(.caption2.bold())
                                .foregroundStyle(accent(context.state))
                        }
                    }
                }
            } compactLeading: {
                HStack(spacing: 4) {
                    Image(systemName: symbol(context.state))
                        .foregroundStyle(accent(context.state))
                }
            } compactTrailing: {
                Text(context.state.haltText ?? context.state.actionText)
                    .font(.caption2.bold())
                    .foregroundStyle(accent(context.state))
                    .lineLimit(1)
            } minimal: {
                Image(systemName: symbol(context.state))
                    .foregroundStyle(accent(context.state))
            }
        }
    }
}

struct ThreatLockScreenView: View {
    let state: ThreatActivityAttributes.ContentState

    private var accentColor: Color { state.isRestored == true ? .green : .red }
    private var shieldSymbol: String { state.isRestored == true ? "checkmark.shield.fill" : "exclamationmark.shield.fill" }

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            ZStack {
                Circle()
                    .fill(accentColor.opacity(0.25))
                    .frame(width: 44, height: 44)
                Image(systemName: shieldSymbol)
                    .font(.title2)
                    .foregroundStyle(accentColor)
            }

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text("CertGuard")
                        .font(.caption.bold())
                        .foregroundStyle(.white.opacity(0.8))
                    Spacer()
                    Text(state.severityText)
                        .font(.caption2.bold())
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(accentColor.opacity(0.3), in: Capsule())
                        .foregroundStyle(.white)
                }
                Text(state.threatTitle)
                    .font(.headline)
                    .foregroundStyle(.white)
                    .lineLimit(2)
                Text(state.summary)
                    .font(.caption2)
                    .foregroundStyle(.white.opacity(0.85))
                    .lineLimit(2)
                if let haltText = state.haltText {
                    Text(haltText)
                        .font(.caption.bold())
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(accentColor.opacity(0.35), in: Capsule())
                        .foregroundStyle(.white)
                }
                HStack(spacing: 8) {
                    Text(state.occurredAt, style: .time)
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.white.opacity(0.65))
                    Spacer()
                    Text(state.actionText)
                        .font(.caption2.bold())
                        .foregroundStyle(accentColor)
                    Text("×\(state.blockedCount)")
                        .font(.caption2.bold())
                        .foregroundStyle(.white.opacity(0.85))
                }
            }
        }
        .padding(14)
    }
}
