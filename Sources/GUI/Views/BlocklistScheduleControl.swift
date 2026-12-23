import SwiftUI

/// How often the blocklists update by themselves, and when they do next
/// (#869). The same control sits under the lists in Profiles and next to the
/// address feeds in Settings, because one schedule covers both kinds of list.
/// It shows nothing with a helper that does not have the choice, or while none
/// is connected, when nobody knows when the next update is.
struct BlocklistScheduleControl: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        if state.helperConnected, let schedule = state.blocklistSchedule {
            Picker("Update lists", selection: Binding(
                get: { schedule.everyHours },
                set: { state.setBlocklistInterval(hours: $0) }
            )) {
                ForEach(BlocklistSchedule.choices, id: \.self) { hours in
                    Text(Self.title(hours: hours)).tag(hours)
                }
            }
            .disabled(state.blocklistScheduleChangePending)
            .help("How often FreeFirewall downloads your blocklists again by itself.")
            // The clock moves on without the helper saying anything.
            TimelineView(.periodic(from: .now, by: 30)) { context in
                Text(Self.nextUpdate(schedule.next, now: context.date))
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let failure = state.blocklistScheduleFailure {
                Label(failure, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    static func title(hours: Int) -> String {
        switch hours {
        case 1: return String(localized: "Every hour")
        case 2: return String(localized: "Every 2 hours")
        case 4: return String(localized: "Every 4 hours")
        case 6: return String(localized: "Every 6 hours")
        case 12: return String(localized: "Every 12 hours")
        case 24: return String(localized: "Every day")
        case 48: return String(localized: "Every 2 days")
        case 72: return String(localized: "Every 3 days")
        default: return String(localized: "Every 7 days")
        }
    }

    static func nextUpdate(_ next: Date?, now: Date) -> String {
        guard let next else { return String(localized: "Updating now…") }
        // The helper looks once a minute, so a due download starts shortly.
        let seconds = next.timeIntervalSince(now)
        guard seconds >= 60 else { return String(localized: "Next update in less than a minute") }
        // The formatter rounds down, so "Every 2 hours" would read "in 1 hour"
        // seconds after an update. Rounded to the nearest unit instead.
        let unit: Double = seconds < 59.5 * 60 ? 60 : seconds < 23.5 * 3600 ? 3600 : 86400
        let formatter = RelativeDateTimeFormatter()
        formatter.dateTimeStyle = .numeric
        return String(localized: "Next update \(formatter.localizedString(fromTimeInterval: (seconds / unit).rounded() * unit))",
                      comment: "The value is a relative time such as “in 5 hours”.")
    }
}
