import Foundation

/// Tells a paged Insights list which helper replies still belong to it.
///
/// Every first page starts a new list (a reload, another range, another app).
/// A page asked for before that, such as a "load more" still on its way, is
/// for the old list and must not be added under the new one (#577).
struct InsightsReplyGate {
    private(set) var current = 0

    /// Starts a new list. Replies for every earlier request are ignored from now on.
    mutating func restart() { current += 1 }

    /// What a request carries so its reply can be checked when it arrives.
    var ticket: Int { current }

    /// Whether a reply for a request with this ticket still belongs to the list on screen.
    func accepts(_ ticket: Int) -> Bool { ticket == current }
}
