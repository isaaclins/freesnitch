import AppKit
import SwiftUI

/// A segmented control whose segments are each as wide as their own label,
/// and whose width depends only on those labels.
///
/// SwiftUI's segmented `Picker` on macOS sized its segments differently
/// depending on which one was selected: the Insights switcher was 544 points
/// wide with Apps selected and 628 with No Name, so the controls beside it
/// were squeezed into wrapped, truncated labels and the whole bar jumped on
/// the first click (#443). `NSSegmentedControl` with `.fit` distribution
/// reports one stable size.
struct FittedSegmentedControl<Value: Hashable>: NSViewRepresentable {
    struct Item {
        var value: Value
        var label: String
    }

    var items: [Item]
    @Binding var selection: Value
    /// What VoiceOver calls the control as a whole.
    var accessibilityLabel: String

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> NSSegmentedControl {
        let control = NSSegmentedControl()
        control.trackingMode = .selectOne
        control.segmentDistribution = .fit
        control.target = context.coordinator
        control.action = #selector(Coordinator.segmentChanged(_:))
        control.setContentHuggingPriority(.required, for: .horizontal)
        control.setContentCompressionResistancePriority(.required, for: .horizontal)
        return control
    }

    func updateNSView(_ control: NSSegmentedControl, context: Context) {
        context.coordinator.parent = self
        if control.segmentCount != items.count {
            control.segmentCount = items.count
        }
        for (index, item) in items.enumerated() where control.label(forSegment: index) != item.label {
            control.setLabel(item.label, forSegment: index)
            // Zero is "as wide as the label", so a count that appears on a
            // segment widens that segment and nothing else.
            control.setWidth(0, forSegment: index)
        }
        let selected = items.firstIndex { $0.value == selection } ?? -1
        if control.selectedSegment != selected {
            control.selectedSegment = selected
        }
        control.setAccessibilityLabel(accessibilityLabel)
        control.invalidateIntrinsicContentSize()
    }

    func sizeThatFits(_ proposal: ProposedViewSize, nsView: NSSegmentedControl, context: Context) -> CGSize? {
        nsView.intrinsicContentSize
    }

    final class Coordinator: NSObject {
        var parent: FittedSegmentedControl

        init(_ parent: FittedSegmentedControl) {
            self.parent = parent
        }

        @objc func segmentChanged(_ sender: NSSegmentedControl) {
            let index = sender.selectedSegment
            guard parent.items.indices.contains(index) else { return }
            parent.selection = parent.items[index].value
        }
    }
}
