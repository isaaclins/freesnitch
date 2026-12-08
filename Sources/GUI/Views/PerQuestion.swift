import Foundation

/// A choice the alert holds for one question only.
///
/// The alert window shows the queue one question at a time in the same view,
/// so plain view state outlives the question it was set for. What was picked
/// for one app (Remember, how wide, how long) then sat ready on the next app's
/// question, and Allow there could save a permanent rule nobody chose for it
/// (#558). Keyed to the question, a new question reads the defaults from its
/// first frame, before anything can be clicked.
struct PerQuestion<Value> {
    private let initial: Value
    private var question: UUID?
    private var chosen: Value

    init(_ initial: Value) {
        self.initial = initial
        self.chosen = initial
    }

    /// What was picked for this question, or the defaults if nothing was.
    func value(for id: UUID) -> Value {
        question == id ? chosen : initial
    }

    mutating func set(_ value: Value, for id: UUID) {
        question = id
        chosen = value
    }
}
