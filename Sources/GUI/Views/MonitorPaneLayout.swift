import CoreGraphics

/// The widths of the Network Monitor's app list and summary, with the map
/// between them taking whatever they leave (#861).
///
/// The user drags both, and what they chose is stored as they chose it. A
/// smaller window only narrows what is shown, so making it bigger again brings
/// their widths back.
struct MonitorPaneLayout: Equatable {
    /// Below this the list's header and its allow and deny buttons no longer
    /// fit beside an app's name.
    static let listMinWidth: CGFloat = 260
    /// Below this too little of an ordinary domain is left beside its traffic.
    static let summaryMinWidth: CGFloat = 200
    /// The least the panes leave for the map while they can still give way.
    static let mapMinWidth: CGFloat = MainWindowMetrics.paneMinWidth
    static let handleWidth: CGFloat = MainWindowMetrics.sidebarHandleWidth

    let list: CGFloat
    let summary: CGFloat
    private let available: CGFloat
    private let isMapVisible: Bool

    /// Fits the stored widths into `available`. When they don't fit, both panes
    /// give up room in proportion to what they have above their minimum.
    init(storedList: CGFloat, storedSummary: CGFloat, available: CGFloat, isMapVisible: Bool) {
        self.available = available
        self.isMapVisible = isMapVisible
        let wantedSummary = max(Self.summaryMinWidth, storedSummary)
        guard isMapVisible else {
            // Without the map the list fills the rest (#473).
            summary = max(Self.summaryMinWidth, min(wantedSummary, available - Self.handleWidth - Self.listMinWidth))
            list = max(0, available - Self.handleWidth - summary)
            return
        }
        let wantedList = max(Self.listMinWidth, storedList)
        let listSpare = wantedList - Self.listMinWidth
        let summarySpare = wantedSummary - Self.summaryMinWidth
        let room = max(0, available - 2 * Self.handleWidth - Self.mapMinWidth - Self.listMinWidth - Self.summaryMinWidth)
        let spare = listSpare + summarySpare
        let scale = spare > room ? room / spare : 1
        list = Self.listMinWidth + listSpare * scale
        summary = Self.summaryMinWidth + summarySpare * scale
    }

    /// The width the list gets when it is dragged to `width`. It stops where
    /// the map would become too narrow, and never moves the summary.
    func draggedList(to width: CGFloat) -> CGFloat {
        let limit = available - 2 * Self.handleWidth - Self.mapMinWidth - summary
        return max(Self.listMinWidth, min(width, limit))
    }

    /// The same for the summary. Without the map it stops at the list instead.
    func draggedSummary(to width: CGFloat) -> CGFloat {
        let limit = isMapVisible
            ? available - 2 * Self.handleWidth - Self.mapMinWidth - list
            : available - Self.handleWidth - Self.listMinWidth
        return max(Self.summaryMinWidth, min(width, limit))
    }
}
