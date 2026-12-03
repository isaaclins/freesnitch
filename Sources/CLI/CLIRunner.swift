import Foundation
import ServiceManagement

/// The helper calls that change policy, so a test can stand in for the root
/// helper and replay a failure after a confirmed change (#257).
protocol CLIPolicyHelper: AnyObject {
    func prepare(timeout: TimeInterval) async throws -> HelperStatus
    func setMode(_ mode: AppMode) async throws
    func listRules(profile: String) async throws -> [Rule]
    func addRule(_ rule: Rule) async throws
    func removeRule(_ id: UUID) async throws
    func importRules(_ rules: [Rule]) async throws
    func authoritativeSnapshot() async throws -> SharedRuleBridge.Snapshot
}

extension CLIPolicyHelper {
    func prepare() async throws -> HelperStatus { try await prepare(timeout: 15) }
    func listRules() async throws -> [Rule] { try await listRules(profile: "") }
}

extension CLIHelperClient: CLIPolicyHelper {}

final class CLIRunner {
    private let invocation: CLIInvocation
    private let makePolicyHelper: () -> CLIPolicyHelper
    private let rememberMode: (AppMode) -> Void
    /// Stands in for the extension delivery in tests; nil sends the
    /// snapshot to the real network extension.
    private let deliverSnapshot: ((SharedRuleBridge.Snapshot) async -> (state: String, message: String?, generation: UInt64?))?

    init(invocation: CLIInvocation,
         makePolicyHelper: @escaping () -> CLIPolicyHelper = { CLIHelperClient() },
         rememberMode: @escaping (AppMode) -> Void = { AppPreferences.set($0.rawValue, forKey: AppPreferences.Key.mode) },
         deliverSnapshot: ((SharedRuleBridge.Snapshot) async -> (state: String, message: String?, generation: UInt64?))? = nil) {
        self.invocation = invocation
        self.makePolicyHelper = makePolicyHelper
        self.rememberMode = rememberMode
        self.deliverSnapshot = deliverSnapshot
    }

    func run() async throws -> CommandResult {
        switch invocation.command {
        case .status: return try await status()
        case .doctor: return await doctor()
        case .mode(let mode): return try await setMode(mode)
        case .rules(let command): return try await rules(command)
        case .monitor(let command): return try await monitor(command)
        case .connections(let limit): return try await connections(limit)
        case .traffic(let limit): return try await traffic(limit)
        case .processes(let limit): return try await processes(limit)
        case .blocked(let limit): return try await blocked(limit)
        case .denied(let limit): return try await denied(limit)
        case .blocklists: return try await listBlocklists()
        case .refreshBlocklists: return try await refreshBlocklists()
        case .blocklist(let id, let enabled): return try await setBlocklist(id: id, enabled: enabled)
        case .ipFeeds: return try await listIPFeeds()
        case .ipFeed(let reference, let enabled): return try await setIPFeed(reference: reference, enabled: enabled)
        case .doh(let url): return try await setDoH(url)
        case .enforcement(let enabled): return try await setEnforcement(enabled)
        case .pf(let operation): return try await pf(operation)
        case .flush: return try await flush()
        case .settings(let command): return try await settings(command)
        case .alerts(let command): return try await alerts(command)
        case .help, .version:
            return CommandResult(data: EmptyPayload(), human: "")
        }
    }

    private func status() async throws -> CommandResult {
        let helper = CLIHelperClient()
        let helperStatus = try await helper.prepare()
        let dohUpstream = try await helper.getDoH()
        let extensionInspection = await ExtensionInspector.inspect()
        let report = statusReport(helperStatus: helperStatus, dohUpstream: dohUpstream, extensionReport: extensionInspection.report)
        return CommandResult(data: report, human: humanStatus(report))
    }

    private func doctor() async -> CommandResult {
        let extensionInspection = await ExtensionInspector.inspect()
        let helper = CLIHelperClient()
        var helperStatus: HelperStatus?
        var helperError: CLIError?
        do {
            helperStatus = try await helper.prepare()
        } catch let error as CLIError {
            helperError = error
        } catch {
            helperError = CLIError(.internalFailure, message: error.localizedDescription)
        }

        let pf = PFProbe.read(helperStatus: helperStatus)
        var findings: [DoctorFinding] = []
        appendHelperFindings(findings: &findings, status: helperStatus, error: helperError, observedVersion: helper.observedVersion,
                             observedAppPath: helper.observedAppPath)
        appendExtensionFindings(findings: &findings, inspection: extensionInspection)
        appendPFFinding(findings: &findings, report: pf)

        let healthy = findings.allSatisfy { $0.state != "problem" }
        let exitCode = findings.first(where: { $0.exitCode != nil })?.exitCode
            .flatMap { CLIExitCode(rawValue: $0) } ?? .success
        let report = DoctorReport(healthy: healthy,
                                  findings: findings,
                                  helper: helperStatus.map(Self.helperReport),
                                  extensionStatus: extensionInspection.report,
                                  pf: pf)
        let doctorError = healthy
            ? nil
            : CLIError(exitCode,
                       code: "doctor_found_problems",
                       message: "Doctor found one or more unhealthy FreeSnitch components.",
                       remediation: "Read each finding's action, fix the first actionable problem, and rerun `freesnitch doctor`.")
        return CommandResult(data: report,
                             human: humanDoctor(report),
                             exitCode: exitCode,
                             error: doctorError)
    }

    private func setMode(_ mode: AppMode) async throws -> CommandResult {
        let helper = makePolicyHelper()
        _ = try await helper.prepare()
        try await helper.setMode(mode)
        rememberMode(mode)
        let snapshot: SharedRuleBridge.Snapshot
        switch await snapshotAfterCommit(helper) {
        case .success(let value): snapshot = value
        case .failure(let snapshotError):
            let report = PolicyChangeReport(operation: "mode",
                                            mode: canonicalMode(mode),
                                            ruleCount: nil,
                                            generation: nil,
                                            extensionSync: RuleMutationBatch.syncNotChecked,
                                            extensionMessage: nil,
                                            snapshotError: CLIErrorPayload(snapshotError))
            return committedWithoutSnapshot(report,
                                            human: "Mode set to \(modeLabel(mode)) (\(canonicalMode(mode))).",
                                            snapshotError: snapshotError)
        }
        let sync = await syncSnapshot(snapshot)
        let report = PolicyChangeReport(operation: "mode",
                                        mode: canonicalMode(snapshot.mode),
                                        ruleCount: snapshot.rules.count,
                                        generation: snapshot.generation,
                                        extensionSync: sync.state,
                                        extensionMessage: sync.message,
                                        snapshotError: nil)
        let warning = sync.message.map { "\nWarning: \($0)" } ?? ""
        return CommandResult(data: report,
                             human: "Mode: \(modeLabel(snapshot.mode)) (\(canonicalMode(snapshot.mode)))\nRules synchronized: \(sync.state) (generation \(snapshot.generation))\(warning)")
    }

    private func rules(_ command: RulesCommand) async throws -> CommandResult {
        switch command {
        case .list(let options): return try await listRules(options)
        case .show(let id): return try await showRule(id)
        case .add(let rule): return try await addRule(rule)
        case .setEnabled(let ids, let enabled): return try await setRulesEnabled(ids, enabled: enabled)
        case .remove(let ids): return try await removeRules(ids)
        case .importFile(let path): return try await importRules(path)
        case .exportFile(let path): return try await exportRules(path)
        }
    }

    private func listRules(_ options: RulesListOptions) async throws -> CommandResult {
        let helper = CLIHelperClient()
        _ = try await helper.prepare()
        let rules = try await helper.listRules(profile: options.profile ?? "")
        var filtered = filterRules(rules, options: options)
        var blocklistInfo: BlocklistInfo?
        if let reference = options.blocklist {
            let lists = try await helper.blocklists()
            blocklistInfo = try resolveBlocklist(reference, from: lists)
            filtered = []
        }
        if let limit = options.limit { filtered = Array(filtered.prefix(limit)) }
        let report = RuleListReport(category: categoryName(options.category),
                                    profile: options.profile,
                                    group: options.group,
                                    blocklist: options.blocklist,
                                    search: options.search,
                                    count: filtered.count,
                                    rules: filtered,
                                    blocklistInfo: blocklistInfo)
        return CommandResult(data: report, human: humanRules(report))
    }

    private func showRule(_ id: UUID) async throws -> CommandResult {
        let helper = CLIHelperClient()
        _ = try await helper.prepare()
        let rules = try await helper.listRules()
        guard let rule = rules.first(where: { $0.id == id }) else {
            throw CLIError(.operationFailed,
                           code: "rule_not_found",
                           message: "No rule with ID \(id.uuidString) exists.",
                           remediation: "Run `freesnitch rules list` to see current rule IDs.")
        }
        return CommandResult(data: rule, human: humanRule(rule))
    }

    private func addRule(_ rule: Rule) async throws -> CommandResult {
        let helper = makePolicyHelper()
        _ = try await helper.prepare()
        try await helper.addRule(rule)
        let snapshot: SharedRuleBridge.Snapshot
        switch await snapshotAfterCommit(helper) {
        case .success(let value): snapshot = value
        case .failure(let snapshotError):
            let report = RuleAddedReport(rule: rule,
                                         generation: nil,
                                         extensionSync: RuleMutationBatch.syncNotChecked,
                                         extensionMessage: nil,
                                         snapshotError: CLIErrorPayload(snapshotError))
            return committedWithoutSnapshot(report,
                                            human: "Added rule \(rule.id.uuidString).\n\(humanRule(rule))",
                                            snapshotError: snapshotError)
        }
        let sync = await syncSnapshot(snapshot)
        let report = RuleAddedReport(rule: rule,
                                     generation: snapshot.generation,
                                     extensionSync: sync.state,
                                     extensionMessage: sync.message,
                                     snapshotError: nil)
        let warning = sync.message.map { "\nWarning: \($0)" } ?? ""
        return CommandResult(data: report,
                             human: "Added rule \(rule.id.uuidString).\n\(humanRule(rule))\nExtension synchronization: \(sync.state) (generation \(snapshot.generation)).\(warning)")
    }

    private func setRulesEnabled(_ ids: [UUID], enabled: Bool) async throws -> CommandResult {
        let helper = makePolicyHelper()
        _ = try await helper.prepare()
        let outcome = try await RuleMutationBatch.run(ids) { id in
            let rules = try await helper.listRules()
            guard var rule = rules.first(where: { $0.id == id }) else { return "rule not found" }
            rule.enabled = enabled
            try await helper.addRule(rule)
            return nil
        }
        let (sync, syncError) = await syncAfterMutation(outcome, helper: helper)
        return RuleMutationBatch.result(operation: enabled ? "enable" : "disable",
                                        pastTense: enabled ? "Enabled" : "Disabled",
                                        ids: ids,
                                        outcome: outcome,
                                        sync: sync,
                                        syncError: syncError)
    }

    private func removeRules(_ ids: [UUID]) async throws -> CommandResult {
        let helper = makePolicyHelper()
        _ = try await helper.prepare()
        let outcome = try await RuleMutationBatch.run(ids) { id in
            try await helper.removeRule(id)
            return nil
        }
        let (sync, syncError) = await syncAfterMutation(outcome, helper: helper)
        return RuleMutationBatch.result(operation: "remove",
                                        pastTense: "Removed",
                                        ids: ids,
                                        outcome: outcome,
                                        sync: sync,
                                        syncError: syncError)
    }

    private func syncAfterMutation(_ outcome: RuleMutationOutcome,
                                   helper: CLIPolicyHelper) async -> ((state: String, message: String?, generation: UInt64?), CLIError?) {
        await RuleMutationBatch.sync(after: outcome,
                                     readSnapshot: { try await helper.authoritativeSnapshot() },
                                     deliver: { await self.syncSnapshot($0) })
    }

    private func importRules(_ path: String) async throws -> CommandResult {
        let data: Data
        if path == "-" {
            data = FileHandle.standardInput.readDataToEndOfFile()
        } else {
            let url = URL(fileURLWithPath: path)
            do {
                // Bound the file by its size before it is read into memory.
                let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
                try RuleExportCodec.validateEncodedSize(size)
                data = try Data(contentsOf: url)
            } catch let error as RuleExportError {
                throw importRejection(error)
            } catch {
                throw CLIError(.invalidArgument, message: "Could not read import file \(path): \(error.localizedDescription).", remediation: "Provide a readable JSON export or use - for standard input.")
            }
        }
        // Decode and validate the complete batch before the helper is touched:
        // a rejected file changes nothing.
        let imported: RuleImport
        do { imported = try RuleExportCodec.decode(data) }
        catch let error as RuleExportError { throw importRejection(error) }
        catch {
            throw CLIError(.invalidArgument,
                           code: "rule_import_rejected",
                           message: "The import file could not be decoded: \(error.localizedDescription).",
                           remediation: "Create a file with `freesnitch rules export` or provide a JSON array of Rule objects.")
        }
        let rules = imported.rules
        let sourceNote = imported.source == .legacyRuleArray
            ? " (legacy plain JSON array)"
            : " (\(RuleExportDocument.formatIdentifier))"
        let helper = makePolicyHelper()
        _ = try await helper.prepare()
        try await helper.importRules(rules)
        let snapshot: SharedRuleBridge.Snapshot
        switch await snapshotAfterCommit(helper) {
        case .success(let value): snapshot = value
        case .failure(let snapshotError):
            let report = RuleImportReport(imported: rules.count,
                                          ids: rules.map(\.id),
                                          source: path,
                                          generation: nil,
                                          extensionSync: RuleMutationBatch.syncNotChecked,
                                          extensionMessage: nil,
                                          snapshotError: CLIErrorPayload(snapshotError))
            return committedWithoutSnapshot(report,
                                            human: "Imported \(rules.count) rules from \(path)\(sourceNote) as an upsert/merge.",
                                            snapshotError: snapshotError)
        }
        let sync = await syncSnapshot(snapshot)
        let report = RuleImportReport(imported: rules.count,
                                      ids: rules.map(\.id),
                                      source: path,
                                      generation: snapshot.generation,
                                      extensionSync: sync.state,
                                      extensionMessage: sync.message,
                                      snapshotError: nil)
        let warning = sync.message.map { "\nWarning: \($0)" } ?? ""
        return CommandResult(data: report,
                             human: "Imported \(rules.count) rules from \(path)\(sourceNote) as an upsert/merge.\nExtension synchronization: \(sync.state) (generation \(snapshot.generation)).\(warning)")
    }

    private func importRejection(_ error: RuleExportError) -> CLIError {
        CLIError(.invalidArgument,
                 code: "rule_import_rejected",
                 message: error.errorDescription ?? "The rule file could not be imported.",
                 remediation: error.remediation)
    }

    private func exportRules(_ path: String?) async throws -> CommandResult {
        let helper = CLIHelperClient()
        _ = try await helper.prepare()
        let rules = try await helper.listRules()
        let document = RuleExportDocument(rules: rules)
        let encodedDocument: Data
        do { encodedDocument = try RuleExportCodec.encode(rules, exportedAt: document.exportedAt) }
        catch let error as RuleExportError {
            throw CLIError(.operationFailed,
                           code: "rule_export_rejected",
                           message: error.errorDescription ?? "The rules could not be exported.",
                           remediation: error.remediation)
        }
        if let path, path != "-" {
            do {
                try encodedDocument.write(to: URL(fileURLWithPath: path), options: .atomic)
            } catch {
                throw CLIError(.operationFailed, message: "Could not write export file \(path): \(error.localizedDescription).", remediation: "Choose a writable output path.")
            }
            let report = RuleExportReport(count: rules.count, output: path, format: document.format)
            return CommandResult(data: report, human: "Exported \(rules.count) rules to \(path).")
        }
        return CommandResult(data: document, human: String(data: encodedDocument, encoding: .utf8) ?? "")
    }

    private func monitor(_ command: MonitorCommand) async throws -> CommandResult {
        switch command {
        case .connections(let limit): return try await connections(limit)
        case .traffic(let limit): return try await traffic(limit)
        case .processes(let limit): return try await processes(limit)
        case .summary(let limit): return try await summary(limit)
        case .blocked(let limit): return try await blocked(limit)
        case .denied(let limit): return try await denied(limit)
        }
    }

    private func connections(_ limit: Int) async throws -> CommandResult {
        let helper = CLIHelperClient()
        let status = try await helper.prepare()
        let saved = try await helper.connections()
        let values = Array(saved.prefix(limit))
        let report = ConnectionsReport(requestedLimit: limit, returned: values.count, connections: values,
                                       warning: await savedRowsWarning(helper, prepared: status, rows: values,
                                                                       coversAllSaved: saved.count < Connection.savedListLimit))
        return CommandResult(data: report, human: Self.humanConnections(report))
    }

    /// Whether saved rows come with a save-failure warning (#277). The status
    /// is read again after the rows, so a save that started failing between
    /// the two reads is not missed; if that second read fails, the status from
    /// before the rows is used.
    private func savedRowsWarning(_ helper: CLIHelperClient, prepared: HelperStatus, rows: [Connection],
                                  coversAllSaved: Bool) async -> String? {
        let latest = await helper.refreshedStatus(timeout: 3) ?? prepared
        return latest.connectionHistoryWriteFailure?.warning(forSavedRows: rows, coversAllSaved: coversAllSaved)
    }

    private func traffic(_ limit: Int) async throws -> CommandResult {
        let helper = CLIHelperClient()
        _ = try await helper.prepare()
        let values = Array(try await helper.trafficSamples().prefix(limit))
        let report = TrafficReport(requestedLimit: limit,
                                   returned: values.count,
                                   samples: values,
                                   note: values.count < limit ? "The helper protocol exposes the current sample, not a history buffer; no samples were invented." : nil)
        return CommandResult(data: report, human: humanTraffic(report))
    }

    private func processes(_ limit: Int) async throws -> CommandResult {
        let helper = CLIHelperClient()
        _ = try await helper.prepare()
        let values = Array(try await helper.processUsage().sorted { ($0.bytesIn + $0.bytesOut) > ($1.bytesIn + $1.bytesOut) }.prefix(limit))
        let report = ProcessUsageReport(requestedLimit: limit, returned: values.count, usage: values)
        return CommandResult(data: report, human: humanProcesses(report))
    }

    private func summary(_ limit: Int) async throws -> CommandResult {
        let helper = CLIHelperClient()
        let status = try await helper.prepare()
        let connections = try await helper.connections()
        let usage = try await helper.processUsage()
        var report = aggregate(connections: connections, usage: usage, limit: limit)
        report.warning = await savedRowsWarning(helper, prepared: status, rows: connections,
                                                coversAllSaved: connections.count < Connection.savedListLimit)
        return CommandResult(data: report, human: Self.humanSummary(report))
    }

    private func blocked(_ limit: Int) async throws -> CommandResult {
        let helper = CLIHelperClient()
        let status = try await helper.prepare()
        let values = Array(try await helper.recentBlocked(limit: limit).prefix(limit))
        let report = ConnectionsReport(requestedLimit: limit, returned: values.count, connections: values,
                                       warning: await savedRowsWarning(helper, prepared: status, rows: values,
                                                                       coversAllSaved: values.count < limit))
        return CommandResult(data: report, human: Self.humanConnections(report, title: "Recently Blocked"))
    }

    private func denied(_ limit: Int) async throws -> CommandResult {
        let helper = CLIHelperClient()
        let status = try await helper.prepare()
        let values = Array(try await helper.recentDenied(limit: limit).prefix(limit))
        let report = ConnectionsReport(requestedLimit: limit, returned: values.count, connections: values,
                                       warning: await savedRowsWarning(helper, prepared: status, rows: values,
                                                                       coversAllSaved: values.count < limit))
        return CommandResult(data: report, human: Self.humanConnections(report, title: "Recently Denied"))
    }

    private func listBlocklists() async throws -> CommandResult {
        let helper = CLIHelperClient()
        let status = try await helper.prepare()
        let values = try await helper.blocklists()
        let report = values.map { BlocklistReport(id: $0.id, name: $0.name, url: $0.url, enabled: $0.enabled, lastUpdated: $0.lastUpdated, entryCount: $0.entryCount) }
        return CommandResult(data: report, human: humanBlocklists(report, dnsProxyActive: status.dnsProxyActive))
    }

    private func refreshBlocklists() async throws -> CommandResult {
        let helper = CLIHelperClient()
        let status = try await helper.prepare()
        try await helper.refreshBlocklists()
        let values = try await helper.blocklists()
        let report = values.map { BlocklistReport(id: $0.id, name: $0.name, url: $0.url, enabled: $0.enabled, lastUpdated: $0.lastUpdated, entryCount: $0.entryCount) }
        return CommandResult(data: report, human: "Refreshed blocklists.\n" + humanBlocklists(report, dnsProxyActive: status.dnsProxyActive))
    }

    private func setBlocklist(id reference: String, enabled: Bool) async throws -> CommandResult {
        let helper = CLIHelperClient()
        _ = try await helper.prepare()
        let lists = try await helper.blocklists()
        let target = try resolveBlocklist(reference, from: lists)
        try await helper.setBlocklist(id: target.id.uuidString, enabled: enabled)
        let report = BlocklistReport(id: target.id, name: target.name, url: target.url, enabled: enabled, lastUpdated: target.lastUpdated, entryCount: target.entryCount)
        return CommandResult(data: report, human: "Blocklist \(target.name) (\(target.id.uuidString)): \(humanBool(enabled)).")
    }

    private func listIPFeeds() async throws -> CommandResult {
        let helper = CLIHelperClient()
        _ = try await helper.prepare()
        let report = try await helper.ipFeeds()
        return CommandResult(data: report, human: humanIPFeeds(report))
    }

    private func setIPFeed(reference: String, enabled: Bool) async throws -> CommandResult {
        let helper = CLIHelperClient()
        _ = try await helper.prepare()
        guard let target = try await helper.ipFeeds().feed(named: reference) else {
            throw CLIError(.operationFailed,
                           code: "ip_feed_not_found",
                           message: "No IP feed named or identified by `\(reference)` exists.",
                           remediation: "Run `freesnitch ip-feeds` to see current IDs and names.")
        }
        let report = try await helper.setIPFeed(id: target.id, enabled: enabled)
        var lines = ["IP feed \(target.name) (\(target.id.uuidString)): \(humanBool(enabled))."]
        if enabled, let feed = report.feeds.first(where: { $0.id == target.id }), let error = feed.lastError {
            lines.append(feed.isBlockingFromLastDownload
                         ? "It could not be downloaded again and still blocks \(feed.loadedEntryCount ?? 0) entries from its last download: \(error)"
                         : feed.isPartlyLoaded
                         ? "Only \(feed.loadedEntryCount ?? 0) of \(feed.entryCount) entries fit under the address limit and block."
                         : "It could not be loaded and is blocking nothing: \(error)")
        }
        return CommandResult(data: report, human: lines.joined(separator: "\n") + "\n" + humanIPFeeds(report))
    }

    private func setDoH(_ value: String) async throws -> CommandResult {
        if let reason = DoHUpstreamValidator.rejectionReason(for: value) {
            throw CLIError(.invalidArgument,
                           message: "Invalid DoH URL `\(value)`: \(reason).",
                           remediation: DoHUpstreamValidator.remediation)
        }
        let helper = CLIHelperClient()
        _ = try await helper.prepare()
        try await helper.setDoH(url: value)
        let report = SettingReport(key: "doh_url", label: "DNS over HTTPS upstream", value: value, changed: true, detail: nil)
        return CommandResult(data: report, human: "DNS over HTTPS upstream: \(value)")
    }

    private func setEnforcement(_ enabled: Bool) async throws -> CommandResult {
        if !enabled { try requireYes("enforcement off") }
        let helper = CLIHelperClient()
        _ = try await helper.prepare()
        do {
            try await helper.setEnforcement(enabled)
        } catch let error as CLIError where error.exitCode == .operationFailed {
            throw CLIError(.pfAnchorFailure,
                           message: "The helper could not turn enforcement \(enabled ? "on" : "off"): \(error.message)",
                           remediation: "Run `freesnitch doctor`; a malformed host specification can reject the whole pf ruleset.")
        }
        AppPreferences.set(enabled, forKey: AppPreferences.Key.enforcement)
        let status = try await helper.prepare()
        let report = Self.helperReport(status)
        return CommandResult(data: report,
                             human: "Enforcement: \(humanBool(enabled)).\nPF anchor: \(pfAnchorSummary(status.pfctlActive, waitsForRestart: status.pfAnchorWaitsForRestart)).\nDNS proxy: \(status.dnsProxySummary).")
    }

    /// "yes", "no", or that the anchor only starts applying after a restart (#485).
    private func pfAnchorSummary(_ active: Bool, waitsForRestart: Bool) -> String {
        guard waitsForRestart else { return humanBool(active) }
        return "loaded, but pf only attaches it after you restart this Mac, so IP blocklists start blocking then"
    }

    private func pf(_ operation: PFCommand) async throws -> CommandResult {
        if case .uninstall = operation { try requireYes("pf uninstall") }
        let helper = CLIHelperClient()
        _ = try await helper.prepare()
        do {
            switch operation {
            case .install: try await helper.installPF()
            case .uninstall: try await helper.uninstallPF()
            }
        } catch let error as CLIError where error.exitCode == .operationFailed {
            throw CLIError(.pfAnchorFailure, message: "The helper could not complete the pf operation: \(error.message)", remediation: "Run `freesnitch doctor` before retrying.")
        }
        let report = PFProbe.read(helperStatus: try? await helper.prepare())
        return CommandResult(data: report, human: "pf \(operationName(operation)) completed.\n\(humanPF(report))")
    }

    private func flush() async throws -> CommandResult {
        try requireYes("flush")
        let helper = CLIHelperClient()
        _ = try await helper.prepare()
        do { try await helper.flush() }
        catch let error as CLIError where error.exitCode == .operationFailed {
            throw CLIError(.pfAnchorFailure, message: "The helper could not flush the pf anchor: \(error.message)", remediation: "Run `freesnitch doctor` and use `pkill -x FreeSnitch` as the emergency fail-open escape hatch.")
        }
        let report = PFProbe.read(helperStatus: try? await helper.prepare())
        return CommandResult(data: report, human: "Firewall flush completed.\n\(humanPF(report))")
    }

    private func settings(_ command: SettingsCommand) async throws -> CommandResult {
        switch command {
        case .helper(let action): return try await helperSettings(action)
        case .boolean(let key, let label, let value): return try await booleanSetting(key: key, label: label, value: value)
        case .enforcement(let value):
            if let value { return try await setEnforcement(value) }
            let helper = CLIHelperClient()
            let status = try await helper.prepare()
            let report = Self.helperReport(status)
            return CommandResult(data: report, human: "Enforcement: \(humanBool(status.enforcementActive)).")
        case .mode(let mode): return try await setMode(mode)
        case .doh(let url): return try await setDoH(url)
        case .dnsStatus:
            let helper = CLIHelperClient()
            let status = try await helper.prepare()
            let failed = status.dnsProxyFailedListeners ?? []
            let detail = (["Port \(status.dnsProxyPort)"] + failed.map { "\($0.transport.uppercased()) on \($0.address) failed (\($0.reason))" })
                .joined(separator: "; ")
            let report = SettingReport(key: "dns_proxy", label: "Local DNS proxy", value: status.dnsProxyActive ? "running" : "stopped", changed: false, detail: detail)
            return CommandResult(data: report, human: "Local DNS proxy on port \(status.dnsProxyPort) is \(status.dnsProxySummary).")
        case .blocklists(let refresh):
            return refresh ? try await refreshBlocklists() : try await listBlocklists()
        case .blocklist(let id, let enabled): return try await setBlocklist(id: id, enabled: enabled)
        }
    }

    private func helperSettings(_ action: HelperSettingsCommand) async throws -> CommandResult {
        if case .openLoginItems = action {
            try openLoginItems()
            let report = HelperSettingsReport(registration: "unknown-from-cli", reachable: false, version: nil, installedVersion: CLIAppBundle.expectedBuildIdentity, stale: false, detail: "Opened System Settings > General > Login Items & Extensions. Helper registration is app-owned; CLI registration state is not authoritative.")
            return CommandResult(data: report, human: "Opened System Settings > General > Login Items & Extensions.\nHelper registration: unknown-from-cli (app-owned).")
        }

        let rawRegistration = helperRegistrationStateRaw()
        let didActivateApp: Bool
        let status: HelperStatus
        do {
            if case .recheck = action,
               rawRegistration == "not-registered" || rawRegistration == "not-found" {
                try activateContainingApp()
                didActivateApp = true
                status = try await pollHelperAfterAppActivation()
            } else {
                didActivateApp = false
                status = try await CLIHelperClient().prepare()
            }
            let observedRegistration = helperRegistrationStateRaw()
            let detail = didActivateApp
                ? "Activated the containing signed FreeSnitch.app. Helper registration is app-owned; CLI did not call SMAppService.register(). CLI observed state: \(observedRegistration), which is not authoritative."
                : "Helper XPC is the authoritative live fact; CLI cannot inspect app-owned SMAppService registration reliably. CLI observed state: \(observedRegistration)."
            let installed = status.installedVersion ?? CLIAppBundle.expectedBuildIdentity
            let report = HelperSettingsReport(registration: "unknown-from-cli", reachable: true, version: status.version, installedVersion: installed, stale: false, detail: detail)
            return CommandResult(data: report, human: "Helper registration: unknown-from-cli (app-owned).\nHelper XPC: reachable (running v\(status.version), installed v\(installed)).\n\(detail)")
        } catch let error as CLIError {
            let observedRegistration = helperRegistrationStateRaw()
            let remediation = helperRemediation(registration: observedRegistration, error: error)
            let stale = error.exitCode == .helperVersionMismatch
            let detail = "CLI observed SMAppService state: \(observedRegistration), but this is not authoritative because registration is app-owned. \(error.message)"
            let report = HelperSettingsReport(registration: "unknown-from-cli", reachable: stale, version: helper(from: error), installedVersion: CLIAppBundle.expectedBuildIdentity, stale: stale, detail: detail)
            // A stale helper is reachable. Saying "unreachable" there hides the
            // one fact the user needs: the running daemon is not the installed
            // build, and only a restart fixes that.
            let reachability = stale
                ? "Helper XPC: reachable, but the running helper is stale.\n\(error.message)"
                : "Helper XPC: unreachable."
            return CommandResult(data: report,
                                 human: "Helper registration: unknown-from-cli (app-owned).\nCLI observed registration: \(observedRegistration) (not authoritative).\n\(reachability)\nWhat to do: \(remediation)",
                                 exitCode: error.exitCode,
                                 error: CLIError(error.exitCode, code: error.code, message: error.message, remediation: remediation, observedHelperVersion: error.observedHelperVersion))
        }
    }

    private func activateContainingApp() throws {
        guard let appURL = CLIAppBundle.appURL,
              appURL.pathExtension == "app" else {
            throw CLIError(.operationFailed,
                           message: "The CLI is not inside a FreeSnitch.app bundle, so it cannot activate the app-owned helper registration path.",
                           remediation: "Launch the signed FreeSnitch.app, use its Register Helper action, then rerun `freesnitch settings helper status`.")
        }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        process.arguments = [appURL.path]
        do {
            try process.run()
            process.waitUntilExit()
        } catch {
            throw CLIError(.operationFailed,
                           message: "Could not activate the containing FreeSnitch.app: \(error.localizedDescription).",
                           remediation: "Launch the signed FreeSnitch.app and use its Register Helper action.")
        }
        guard process.terminationStatus == 0 else {
            throw CLIError(.operationFailed,
                           message: "The containing FreeSnitch.app could not be activated (open exited \(process.terminationStatus)).",
                           remediation: "Launch the signed FreeSnitch.app and use its Register Helper action.")
        }
    }

    private func pollHelperAfterAppActivation() async throws -> HelperStatus {
        var lastError: CLIError?
        for attempt in 0..<6 {
            let registration = helperRegistrationStateRaw()
            if registration == "enabled" || registration == "requires-approval" || attempt > 0 {
                let helper = CLIHelperClient()
                do {
                    return try await helper.prepare(timeout: 1)
                } catch let error as CLIError {
                    lastError = error
                }
            }
            if attempt < 5 {
                try? await Task.sleep(nanoseconds: 500_000_000)
            }
        }
        throw lastError ?? CLIError(.helperUnreachable, message: "The helper did not become reachable after activating the signed FreeSnitch.app.")
    }

    private func helperRemediation(registration: String, error: CLIError) -> String {
        switch registration {
        case "enabled":
            return "Helper XPC is unreachable although the CLI observed an enabled registration. Do not unregister it. Run `\(AppConstants.helperKickstartCommand)` only if launchd still has the service, then rerun `freesnitch settings helper status`."
        case "requires-approval":
            return "Use the signed FreeSnitch.app Register Helper action, then approve FreeSnitch in System Settings > General > Login Items & Extensions. Registration must happen before the kickstart command can work."
        case "not-registered", "not-found":
            return "The CLI cannot register the app-owned helper. Launch the signed FreeSnitch.app and use its Register Helper action, then approve it in System Settings if prompted. If it remains unavailable, rerun `freesnitch settings helper status`."
        default:
            return "The CLI cannot inspect app-owned SMAppService registration reliably. Launch the signed FreeSnitch.app and use its Register Helper action, then rerun `freesnitch settings helper status`.\(error.message.isEmpty ? "" : " Last XPC error: \(error.message)")"
        }
    }

    private func booleanSetting(key: String, label: String, value: Bool?) async throws -> CommandResult {
        if key == "launch-at-login" {
            let service = SMAppService.mainApp
            if let value {
                do {
                    if value { try service.register() }
                    else { try await service.unregister() }
                } catch {
                    throw CLIError(.operationFailed, message: "Could not change launch at login: \(error.localizedDescription).", remediation: "Run the command from the FreeSnitch app bundle and inspect Login Items in System Settings.")
                }
            }
            let enabled = service.status == .enabled
            let report = BooleanStateReport(key: key, label: label, value: enabled)
            return CommandResult(data: report, human: "Launch at login: \(humanBool(enabled)).")
        }
        let current = AppPreferences.bool(forKey: key)
        let selected = value ?? current
        if let value { AppPreferences.set(value, forKey: key) }
        let report = BooleanStateReport(key: key, label: label, value: selected)
        return CommandResult(data: report, human: "\(label.capitalized): \(humanBool(selected)).")
    }

    private func openLoginItems() throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        process.arguments = ["x-apple.systempreferences:com.apple.LoginItems-Settings.extension"]
        do {
            try process.run()
            process.waitUntilExit()
        } catch {
            throw CLIError(.operationFailed, message: "Could not open Login Items in System Settings: \(error.localizedDescription).", remediation: "Open System Settings > General > Login Items & Extensions manually.")
        }
        guard process.terminationStatus == 0 else {
            throw CLIError(.operationFailed, message: "System Settings refused the Login Items URL.", remediation: "Open System Settings > General > Login Items & Extensions manually.")
        }
    }

    private func helperRegistrationStateRaw() -> String {
        guard CLIAppBundle.appURL != nil else { return "unknown-from-cli" }
        let service = SMAppService.daemon(plistName: "io.isaaclins.freesnitch.helper.plist")
        switch service.status {
        case .enabled: return "enabled"
        case .requiresApproval: return "requires-approval"
        case .notRegistered: return "not-registered"
        case .notFound: return "not-found"
        @unknown default: return "unknown-from-cli"
        }
    }

    private func helperRegistrationState() -> String {
        "unknown-from-cli"
    }

    /// Reads the helper's policy after a change the helper already confirmed.
    /// A failure here is returned, not thrown, so the caller still reports the
    /// saved change instead of a bare error that invites a retry (#257).
    private func snapshotAfterCommit(_ helper: CLIPolicyHelper) async -> Result<SharedRuleBridge.Snapshot, CLIError> {
        do {
            return .success(try await helper.authoritativeSnapshot())
        } catch let error as CLIError {
            return .failure(error)
        } catch {
            return .failure(CLIError(.internalFailure, message: error.localizedDescription))
        }
    }

    /// The receipt for a confirmed change whose follow-up snapshot failed:
    /// the report keeps what changed, the snapshot failure rides alongside in
    /// `snapshotError`, and the command still exits nonzero.
    private func committedWithoutSnapshot<T: Encodable>(_ report: T, human: String, snapshotError: CLIError) -> CommandResult {
        CommandResult(data: report,
                      human: "\(human)\nSaved in the helper. The policy snapshot could not be read afterwards (\(snapshotError.code)), so the network extension was not updated from this command.\nDo not repeat the command; the change is already saved.",
                      exitCode: .operationFailed,
                      error: RuleMutationBatch.savedButSnapshotFailed(snapshotError))
    }

    private func syncSnapshot(_ snapshot: SharedRuleBridge.Snapshot) async -> (state: String, message: String?, generation: UInt64?) {
        if let deliverSnapshot { return await deliverSnapshot(snapshot) }
        do {
            let data = try RuleTransportBoundary.encodeSnapshot(snapshot)
            let status = try await CLIExtensionClient().updateSnapshot(data)
            if status.state == "ready" {
                return ("ready", nil, status.generation ?? snapshot.generation)
            }
            return (status.state,
                    status.message ?? "The extension acknowledged the connection but did not accept a ready rule snapshot.",
                    status.generation ?? snapshot.generation)
        } catch let error as ExtensionClientError {
            return ("not-delivered", "Rules remain saved in the helper, but the network extension did not receive the snapshot: \(error.message)", snapshot.generation)
        } catch {
            return ("not-delivered", "Rules remain saved in the helper, but the network extension snapshot could not be encoded or delivered: \(error.localizedDescription)", snapshot.generation)
        }
    }

    private func statusReport(helperStatus: HelperStatus, dohUpstream: String, extensionReport: ExtensionReport) -> StatusReport {
        StatusReport(version: helperStatus.version,
                     mode: canonicalMode(helperStatus.mode),
                     modeLabel: modeLabel(helperStatus.mode),
                     enforcement: helperStatus.enforcementActive,
                     dohUpstream: dohUpstream,
                     helper: Self.helperReport(helperStatus),
                     extensionStatus: extensionReport)
    }

    /// The running helper version carried by a mismatch error, when the helper
    /// answered before the check refused it.
    private func helper(from error: CLIError) -> String? {
        guard error.exitCode == .helperVersionMismatch else { return nil }
        return error.observedHelperVersion
    }

    static func helperReport(_ status: HelperStatus) -> HelperReport {
        HelperReport(reachable: true,
                     version: status.version,
                     expectedVersion: CLIAppBundle.expectedBuildIdentity,
                     installedVersion: status.installedVersion,
                     versionMatches: AppConstants.identityMatches(reported: status.version, expected: CLIAppBundle.expectedBuildIdentity),
                     running: status.running,
                     pfctlActive: status.pfctlActive,
                     pfctlError: status.pfctlError,
                     pfAnchorAttached: status.pfAnchorAttached,
                     dnsProxyActive: status.dnsProxyActive,
                     dnsProxyPort: status.dnsProxyPort,
                     dnsProxyFailedListeners: status.dnsProxyFailedListeners,
                     dnsProxySummary: status.dnsProxySummary,
                     activeRules: status.activeRules,
                     blockedToday: status.blockedToday,
                     policyGeneration: status.policyGeneration,
                     connectionHistoryWriteFailure: status.connectionHistoryWriteFailure,
                     monitorSourceFailures: status.monitorSourceFailures,
                     monitorSummary: status.monitorSummary)
    }

    private func filterRules(_ rules: [Rule], options: RulesListOptions) -> [Rule] {
        var result = rules
        switch options.category {
        case .all: break
        case .active: result = result.filter { $0.enabled && $0.action == .allow }
        case .deny: result = result.filter { $0.action == .deny }
        case .recentChanges: result = result.filter { $0.createdAt >= Date().addingTimeInterval(-7 * 24 * 3600) }.sorted { $0.createdAt > $1.createdAt }
        case .recentlyUsed: result = result.filter { $0.lastUsedAt != nil }.sorted { ($0.lastUsedAt ?? .distantPast) > ($1.lastUsedAt ?? .distantPast) }
        case .temporary: result = result.filter { $0.temporary }
        case .unapproved: result = result.filter { $0.action == .ask }
        }
        if let group = options.group { result = result.filter { $0.groupName == group } }
        if let search = options.search, !search.isEmpty {
            result = result.filter {
                ($0.processName ?? "").localizedCaseInsensitiveContains(search) ||
                ($0.remoteHost ?? "").localizedCaseInsensitiveContains(search)
            }
        }
        return result
    }

    private func resolveBlocklist(_ reference: String, from lists: [BlocklistInfo]) throws -> BlocklistInfo {
        if let id = UUID(uuidString: reference), let match = lists.first(where: { $0.id == id }) { return match }
        if let match = lists.first(where: { $0.name.caseInsensitiveCompare(reference) == .orderedSame }) { return match }
        throw CLIError(.operationFailed,
                       code: "blocklist_not_found",
                       message: "No blocklist named or identified by `\(reference)` exists.",
                       remediation: "Run `freesnitch blocklists` to see current IDs and names.")
    }

    private func aggregate(connections saved: [Connection], usage: [ProcessUsage], limit: Int) -> AggregateSummary {
        // Saved history holds one row per socket per poll, each with that
        // socket's running total, so only the latest row of each counts (#466).
        let connections = Connection.latestPerSocket(saved)
        struct ProcessValue {
            var name: String
            var bundle: String?
            var path: String?
            var bytesIn: Int64
            var bytesOut: Int64
            var usageIn: Int64 = 0
            var usageOut: Int64 = 0
            var hasUsage = false
        }
        var processes: [String: ProcessValue] = [:]
        var domains: [String: (Int64, Int64)] = [:]
        var countries: [String: (String, Int64, Int64)] = [:]
        func key(for connection: Connection) -> String {
            connection.processBundleId ?? connection.processPath
        }
        for connection in connections {
            let key = key(for: connection)
            var value = processes[key] ?? ProcessValue(name: connection.processName,
                                                        bundle: connection.processBundleId,
                                                        path: connection.processPath,
                                                        bytesIn: 0,
                                                        bytesOut: 0)
            value.bytesIn += connection.bytesIn
            value.bytesOut += connection.bytesOut
            processes[key] = value
            let domain = connection.remoteHost.isEmpty ? connection.remoteIP : connection.remoteHost
            var domainValue = domains[domain] ?? (0, 0)
            domainValue.0 += connection.bytesIn
            domainValue.1 += connection.bytesOut
            domains[domain] = domainValue
            if let code = connection.countryCode, !code.isEmpty {
                var countryValue = countries[code] ?? (connection.country ?? code, 0, 0)
                countryValue.1 += connection.bytesIn
                countryValue.2 += connection.bytesOut
                countries[code] = countryValue
            }
        }
        for item in usage {
            let connection = item.pid.flatMap { pid in connections.first { $0.pid == pid } }
                ?? connections.first { $0.processName == item.processName }
            guard let connection else { continue }
            let processKey = key(for: connection)
            guard var value = processes[processKey] else { continue }
            // The process total already covers its connections; adding both
            // counted the same traffic twice. Like the app's Top Processes,
            // it replaces the connection sum when there is one.
            value.usageIn += item.bytesIn
            value.usageOut += item.bytesOut
            value.hasUsage = true
            processes[processKey] = value
        }
        for (processKey, value) in processes where value.hasUsage {
            processes[processKey]?.bytesIn = value.usageIn
            processes[processKey]?.bytesOut = value.usageOut
        }
        let topProcesses = processes.values
            .sorted { ($0.bytesIn + $0.bytesOut) > ($1.bytesIn + $1.bytesOut) }
            .prefix(limit)
            .map { AggregateProcess(name: $0.name, processBundleId: $0.bundle, processPath: $0.path, bytesIn: $0.bytesIn, bytesOut: $0.bytesOut, totalBytes: $0.bytesIn + $0.bytesOut) }
        let topDomains = domains
            .map { AggregateDomain(domain: $0.key, bytesIn: $0.value.0, bytesOut: $0.value.1, totalBytes: $0.value.0 + $0.value.1) }
            .sorted { $0.totalBytes > $1.totalBytes }
            .prefix(limit)
        let topCountries = countries
            .map { AggregateCountry(country: $0.value.0, countryCode: $0.key, bytesIn: $0.value.1, bytesOut: $0.value.2, totalBytes: $0.value.1 + $0.value.2) }
            .sorted { $0.totalBytes > $1.totalBytes }
            .prefix(limit)
        return AggregateSummary(requestedLimit: limit,
                                topProcesses: Array(topProcesses),
                                topDomains: Array(topDomains),
                                topCountries: Array(topCountries),
                                countryData: topCountries.isEmpty ? "No country metadata was present in helper connection records." : "Country totals use metadata present in helper connection records.")
    }

    // MARK: - Pending connection alerts

    private func alerts(_ command: AlertsCommand) async throws -> CommandResult {
        switch command {
        case .list: return try await listAlerts()
        case .answer(let request): return try await answerAlert(request)
        }
    }

    private func listAlerts() async throws -> CommandResult {
        let helper = CLIHelperClient()
        _ = try await helper.prepare()
        let listing = try await helper.pendingAlerts()
        let now = Date()
        let report = PendingAlertsReport(count: listing.alerts.count,
                                         appAttached: listing.guiAttached,
                                         capacity: listing.capacity,
                                         alerts: listing.alerts.map { PendingAlertRow($0, now: now) },
                                         reason: listing.reason)
        return CommandResult(data: report, human: humanAlerts(report))
    }

    private func answerAlert(_ request: PendingAlertAnswerRequest) async throws -> CommandResult {
        let helper = CLIHelperClient()
        _ = try await helper.prepare()
        let response = try await helper.answerPendingAlert(request)
        let scope = request.answer.remember.storesRule
            ? (request.answer.scope ?? response.descriptor.map(PendingAlertRuleFactory.defaultScope(for:)))?.rawValue
            : nil
        let report = AlertAnswerReport(id: response.id,
                                       state: response.state.rawValue,
                                       allow: response.allow,
                                       decision: response.allow.map { $0 ? "allow" : "deny" },
                                       answeredBy: response.answeredBy?.rawValue,
                                       resolvedAt: response.resolvedAt,
                                       scope: scope,
                                       remember: request.answer.remember.describedValue,
                                       ruleStored: response.ruleStored,
                                       ruleId: response.ruleID,
                                       ruleMessage: response.ruleMessage,
                                       message: response.message)
        // Each way of failing to answer is its own fact with its own code. A
        // caller scripting this must be able to tell "too late" from "someone
        // else answered" from "that alert never existed".
        let failure: CLIError?
        switch response.state {
        case .answered:
            failure = response.ruleMessage.map {
                CLIError(.operationFailed,
                         code: "alert_rule_not_stored",
                         message: "The flow was answered, but the remembered rule was not stored: \($0)",
                         remediation: "Create the rule explicitly with `freesnitch rules add`, or answer without --remember.")
            }
        case .alreadyAnswered:
            failure = CLIError(.operationFailed,
                               code: "alert_already_answered",
                               message: response.message,
                               remediation: "An alert resolves exactly once. Run `freesnitch alerts list` for the alerts still waiting.")
        case .expired:
            failure = CLIError(.operationFailed,
                               code: "alert_expired",
                               message: response.message,
                               remediation: "Alerts stay answerable for at most \(Int(PendingAlertLimits.maxLifetime)) seconds, always less than the flow's own ask timeout. Answer sooner, or create a rule with `freesnitch rules add`.")
        case .ownerDisconnected:
            failure = CLIError(.operationFailed,
                               code: "alert_owner_disconnected",
                               message: response.message,
                               remediation: "The app that showed this alert quit or lost its connection to the helper, so nothing can answer it now. Reopen FreeSnitch, or create a rule with `freesnitch rules add`.")
        case .unknown:
            failure = CLIError(.operationFailed,
                               code: "alert_not_found",
                               message: response.message,
                               remediation: "Run `freesnitch alerts list` for the current alert IDs. IDs are not reused and do not survive a helper restart.")
        }
        return CommandResult(data: report,
                             human: humanAlertAnswer(report),
                             exitCode: failure?.exitCode ?? .success,
                             error: failure)
    }

    private func humanAlerts(_ report: PendingAlertsReport) -> String {
        guard !report.alerts.isEmpty else {
            return "Pending alerts: none.\n\(report.reason ?? "")"
        }
        let rows = report.alerts.map { alert in
            "  \(alert.id.uuidString)  \(alert.process.isEmpty ? "unnamed process" : alert.process) -> \(alert.destination):\(alert.port)\n    address=\(alert.address.isEmpty ? "-" : alert.address) direction=\(alert.direction) protocol=\(alert.protocolName) expires in \(alert.secondsRemaining)s"
        }.joined(separator: "\n")
        return "Pending alerts (\(report.count) of at most \(report.capacity))\n\(rows)\n\nAnswer one with: freesnitch alerts answer ID --allow|--deny [--scope process|domain|ip|port] [--remember 30m|--temporary]"
    }

    private func humanAlertAnswer(_ report: AlertAnswerReport) -> String {
        var lines = ["Alert \(report.id.uuidString): \(report.state)", "  \(report.message)"]
        if report.ruleStored, let ruleId = report.ruleId {
            lines.append("  Stored rule \(ruleId.uuidString) (scope \(report.scope ?? "-"), remember \(report.remember)).")
        }
        if let ruleMessage = report.ruleMessage {
            lines.append("  Rule: \(ruleMessage)")
        }
        return lines.joined(separator: "\n")
    }

    private func requireYes(_ operation: String) throws {
        guard invocation.yes else {
            throw CLIError(.refused,
                           message: "`\(operation)` is a recovery/destructive operation and requires explicit --yes. The CLI never prompts.",
                           remediation: "Re-run `freesnitch \(operation) --yes` after checking the command and keeping `pkill -x FreeSnitch` available as the emergency fail-open escape hatch.")
        }
    }

    private func operationName(_ operation: PFCommand) -> String {
        switch operation {
        case .install: return "install"
        case .uninstall: return "uninstall"
        }
    }

    private func categoryName(_ category: RuleCategory) -> String {
        switch category {
        case .all: return "all"
        case .active: return "active"
        case .deny: return "deny"
        case .recentChanges: return "recent-changes"
        case .recentlyUsed: return "recently-used"
        case .temporary: return "temporary"
        case .unapproved: return "unapproved"
        }
    }

    /// The status line for connection saving (#277).
    static func connectionHistoryLine(_ helper: HelperReport) -> String {
        helper.connectionHistoryWriteFailure.map { $0.statusLine } ?? "saving"
    }

    private func humanStatus(_ report: StatusReport) -> String {
        """
        FreeSnitch status
          Version: \(report.version)
          Mode: \(report.modeLabel) (\(report.mode))
          Enforcement: \(humanBool(report.enforcement))
          Helper: \(report.helper.reachable ? "reachable" : "unreachable") (running \(report.helper.running ? "yes" : "no"))
          Traffic monitor: \(report.helper.monitorSummary)
          PF anchor: \(pfAnchorSummary(report.helper.pfctlActive, waitsForRestart: report.helper.pfctlActive && report.helper.pfAnchorAttached == false))
          DNS proxy on port \(report.helper.dnsProxyPort): \(report.helper.dnsProxySummary)
          DoH upstream: \(report.dohUpstream)
          Connection history: \(Self.connectionHistoryLine(report.helper))
          Extension approval: \(report.extensionStatus.approval)
          Extension XPC running: \(report.extensionStatus.running)
          Filter configuration: \(report.extensionStatus.filterConfiguration) (enabled \(report.extensionStatus.filterEnabled))
          Rule snapshot (direct extension XPC): \(report.extensionStatus.snapshot.state)\(report.extensionStatus.snapshot.ruleCount.map { " (\($0) rules)" } ?? "")\(report.extensionStatus.snapshot.generation.map { " generation \($0)" } ?? "")
        \(report.extensionStatus.message.map { "  Detail: \($0)" } ?? "")
        """
    }

    private func humanDoctor(_ report: DoctorReport) -> String {
        let hasUnknown = report.findings.contains { $0.state == "unknown" }
        let header = report.healthy
            ? (hasUnknown ? "FreeSnitch doctor: no provable problems" : "FreeSnitch doctor: healthy")
            : "FreeSnitch doctor: problems found"
        let body = report.findings.map { finding in
            let label = finding.state.uppercased()
            return "[\(label)] \(finding.message)\n       What to do: \(finding.action)"
        }.joined(separator: "\n")
        return header + "\n" + body
    }

    private func humanRules(_ report: RuleListReport) -> String {
        if let blocklist = report.blocklistInfo {
            return "Blocklist: \(blocklist.name) (\(blocklist.id.uuidString))\n  Enabled: \(humanBool(blocklist.enabled))\n  Entries: \(blocklist.entryCount)\n  URL: \(blocklist.url)"
        }
        if report.rules.isEmpty { return "No rules matched (category \(report.category))." }
        return report.rules.map(humanRule).joined(separator: "\n\n")
    }

    private func humanRule(_ rule: Rule) -> String {
        let process = rule.processName ?? rule.processBundleId ?? rule.processPath ?? "Any Process"
        let destination = rule.remoteHost ?? rule.remoteIP ?? "Any destination"
        let port = rule.remotePort.map { ":\($0)" } ?? ""
        return "\(rule.id.uuidString)  \(rule.enabled ? "enabled" : "disabled")  \(rule.action.rawValue)\n  \(process) -> \(destination)\(port)\n  direction=\(rule.direction.rawValue) scope=\(rule.scope.rawValue) priority=\(rule.priority) profile=\(rule.profile)\n  group=\(rule.groupName ?? "-") temporary=\(rule.temporary ? "yes" : "no") hits=\(rule.hitCount)\n  created=\(formatDate(rule.createdAt))\(rule.expiresAt.map { " expires=\(formatDate($0))" } ?? "")\(rule.notes.map { "\n  notes=\($0)" } ?? "")"
    }

    static func humanConnections(_ report: ConnectionsReport, title: String = "Connections") -> String {
        // The warning goes first, so an old or empty list is never read as current (#277).
        let warning = report.warning.map { "Warning: \($0)\n" } ?? ""
        if report.connections.isEmpty { return warning + "\(title): none." }
        return warning + "\(title) (\(report.returned), limit \(report.requestedLimit))\n" + report.connections.map { connection in
            let destination = connection.remoteHost.isEmpty ? connection.remoteIP : connection.remoteHost
            return "  \(connection.processName) [pid \(connection.pid)] -> \(destination):\(connection.remotePort) \(connection.status.rawValue) in=\(connection.bytesIn) out=\(connection.bytesOut)"
        }.joined(separator: "\n")
    }

    private func humanTraffic(_ report: TrafficReport) -> String {
        if report.samples.isEmpty { return "Traffic: no sample." }
        return "Traffic samples (\(report.returned), limit \(report.requestedLimit))\n" + report.samples.map { "  \(formatDate($0.timestamp)) in=\($0.bytesIn) B/s out=\($0.bytesOut) B/s" }.joined(separator: "\n") + (report.note.map { "\nNote: \($0)" } ?? "")
    }

    private func humanProcesses(_ report: ProcessUsageReport) -> String {
        if report.usage.isEmpty { return "Per-process usage: none." }
        return "Per-process usage (\(report.returned), limit \(report.requestedLimit))\n" + report.usage.map { "  \($0.processName)\($0.pid.map { " [pid \($0)]" } ?? "") in=\($0.bytesIn) out=\($0.bytesOut)" }.joined(separator: "\n")
    }

    static func humanSummary(_ report: AggregateSummary) -> String {
        let processes = report.topProcesses.map { "  \($0.name): \($0.totalBytes) bytes" }.joined(separator: "\n")
        let domains = report.topDomains.map { "  \($0.domain): \($0.totalBytes) bytes" }.joined(separator: "\n")
        let countries = report.topCountries.map { "  \($0.country) (\($0.countryCode)): \($0.totalBytes) bytes" }.joined(separator: "\n")
        return (report.warning.map { "Warning: \($0)\n\n" } ?? "") + "Top processes\n\(processes.isEmpty ? "  none" : processes)\n\nTop domains\n\(domains.isEmpty ? "  none" : domains)\n\nTop countries\n\(countries.isEmpty ? "  none" : countries)\n\n\(report.countryData)"
    }

    /// Blocklists are enforced only by the helper's DNS proxy, so a list that
    /// reads `on` is not evidence that anything is being blocked. The GUI says
    /// this in both places it shows blocklists; the CLI must not be the one
    /// surface that implies more protection than exists.
    private func humanBlocklists(_ values: [BlocklistReport], dnsProxyActive: Bool) -> String {
        if values.isEmpty { return "Blocklists: none." }
        let listing = values.map { "  \($0.id.uuidString)  \($0.name)  \($0.enabled ? "on" : "off")  entries=\($0.entryCount)\($0.lastUpdated.map { " updated=\(formatDate($0))" } ?? "")" }.joined(separator: "\n")
        var notes = [Self.blocklistScopeNote]
        if !dnsProxyActive && values.contains(where: { $0.enabled }) {
            notes.append("The DNS proxy is not running, so enabled blocklists are currently blocking nothing. Turn on enforcement with `freesnitch enforcement on` to activate them.")
        }
        return listing + "\n\n" + notes.joined(separator: "\n")
    }

    private func humanIPFeeds(_ report: IPFeedsReport) -> String {
        let listing = report.feeds.map { feed -> String in
            var line = "  \(feed.id.uuidString)  \(feed.name)  \(feed.enabled ? "on" : "off")"
            if feed.enabled || feed.lastUpdated != nil { line += "  entries=\(feed.entryCount)" }
            if feed.rejectedCount > 0 { line += " rejected=\(feed.rejectedCount)" }
            if let date = feed.lastUpdated { line += " updated=\(formatDate(date))" }
            if feed.isBlockingFromLastDownload, let error = feed.lastError {
                line += "\n      download failed, still blocking \(feed.loadedEntryCount ?? 0) entries from the last download: \(error)"
            } else if feed.isPartlyLoaded {
                line += "\n      partly loaded: \(feed.loadedEntryCount ?? 0) of \(feed.entryCount) entries fit under the address limit"
            } else if feed.enabled, let error = feed.lastError {
                line += "\n      not loaded: \(error)"
            }
            return line
        }.joined(separator: "\n")
        let feeds = report.feeds.isEmpty ? "IP feeds: none." : listing
        let summary = report.addressTableRefused ? IPFeedsReport.refusedSummary : report.status.summary
        return feeds + "\n\n" + summary + "\n" + Self.ipFeedScopeNote
    }

    static let ipFeedScopeNote = "IP feeds block connections to the listed addresses in the pf firewall, for every app, while enforcement is on. Loopback, DHCP, private and shared ranges, and your DNS servers are never blocked."

    static let blocklistScopeNote = "Blocklists filter DNS names only. They do not stop connections made to hardcoded IP addresses or names resolved by an app's own encrypted DNS, such as Chrome and Firefox DoH."

    private func humanPF(_ report: PFReport) -> String {
        "PF anchor \(report.anchor): installed=\(report.installed), valid=\(report.valid), helper-loaded=\(report.helperLoaded.map(humanBool) ?? "unknown")\(report.message.map { "\n  \($0)" } ?? "")"
    }

    private func appendHelperFindings(findings: inout [DoctorFinding], status: HelperStatus?, error: CLIError?, observedVersion: String?,
                                      observedAppPath: String? = nil) {
        if let status {
            findings.append(DoctorFinding(id: "helper_reachable", state: "ok", message: "The privileged helper is reachable.", action: "No action needed.", exitCode: nil))
            let expectedIdentity = CLIAppBundle.expectedBuildIdentity
            let versionMatches = AppConstants.identityMatches(reported: status.version, expected: expectedIdentity)
            findings.append(DoctorFinding(id: "helper_version", state: versionMatches ? "ok" : "problem", message: versionMatches ? "The helper process is running \(status.version), which is the installed build." : "The helper process is running \(status.version), but the installed build is \(expectedIdentity). Helper-side fixes are not active until the running process is replaced.", action: versionMatches ? "No action needed." : HelperOtherCopyMessage.staleHelperAction(other: AppBundleIdentity.otherCopy(helperAppPath: status.appPath, thisAppPath: AppBundleIdentity.containingAppURL?.path), kickstartCommand: AppConstants.helperKickstartCommand), exitCode: versionMatches ? nil : CLIExitCode.helperVersionMismatch.rawValue))
            if let other = AppBundleIdentity.otherCopy(helperAppPath: status.appPath,
                                                       thisAppPath: AppBundleIdentity.containingAppURL?.path) {
                findings.append(DoctorFinding(id: "helper_copy", state: "problem", message: HelperOtherCopyMessage.detail(other: other, this: AppBundleIdentity.containingAppURL?.path ?? "unknown"), action: "Do not unregister the helper. " + HelperOtherCopyMessage.keep(other: other), exitCode: nil))
            }
            // Overall traffic still moves without nettop or lsof, so a
            // monitor missing one looked healthy (#254).
            if status.running, let failed = status.monitorSourceFailures, !failed.isEmpty {
                findings.append(DoctorFinding(id: "monitor_sources", state: "problem", message: "The traffic monitor is \(status.monitorSummary).", action: "Click Restart Monitor on the Monitor page of the app, or restart the helper with `\(AppConstants.helperKickstartCommand)`. If it keeps failing, check that /usr/bin/nettop and /usr/sbin/lsof run in Terminal.", exitCode: nil))
            }
            return
        }
        let reachable = error?.exitCode == .helperVersionMismatch
        let registration = helperRegistrationState()
        let reachabilityAction = error.map { helperRemediation(registration: registration, error: $0) }
            ?? helperRemediation(registration: registration, error: CLIError(.helperUnreachable, message: "The helper could not be reached."))
        findings.append(DoctorFinding(id: "helper_reachable", state: reachable ? "ok" : "problem", message: reachable ? "The helper answered, but it is not the build this app expects." : "The privileged helper could not be reached.", action: reachable ? "See the helper version finding." : reachabilityAction, exitCode: reachable ? nil : (error?.exitCode ?? CLIExitCode.helperUnreachable).rawValue))
        let staleExpected = CLIAppBundle.expectedBuildIdentity
        let staleReported = observedVersion ?? error?.observedHelperVersion ?? "unknown"
        let staleMessage = "A helper process from an earlier install is still running. It is running \(staleReported), but the installed build is \(staleExpected), so helper-side fixes are not active."
        let thisCopy = AppBundleIdentity.containingAppURL?.path
        let otherCopy = reachable ? AppBundleIdentity.otherCopy(helperAppPath: observedAppPath, thisAppPath: thisCopy) : nil
        findings.append(DoctorFinding(id: "helper_version", state: reachable ? "problem" : "unknown", message: reachable ? staleMessage : "The helper version could not be checked.", action: reachable ? HelperOtherCopyMessage.staleHelperAction(other: otherCopy, kickstartCommand: AppConstants.helperKickstartCommand) : "Fix helper reachability first, then rerun doctor.", exitCode: reachable ? CLIExitCode.helperVersionMismatch.rawValue : nil))
        if let otherCopy {
            findings.append(DoctorFinding(id: "helper_copy", state: "problem", message: HelperOtherCopyMessage.detail(other: otherCopy, this: thisCopy ?? "unknown"), action: "Do not unregister the helper. " + HelperOtherCopyMessage.keep(other: otherCopy), exitCode: nil))
        }
    }

    func appendExtensionFindings(findings: inout [DoctorFinding], inspection: ExtensionInspection) {
        if let error = inspection.bundleInspectionError {
            findings.append(DoctorFinding(id: "extension_approval", state: "unknown", message: "Could not tell whether this build embeds the network extension, so its approval was not checked. \(error).", action: "Check that Contents/Library/SystemExtensions in the FreeSnitch app is readable (reinstall the app if it is damaged), then rerun doctor.", exitCode: nil))
            findings.append(DoctorFinding(id: "filter_configuration", state: "unknown", message: "The content filter configuration was not checked because the app bundle's system extension folder could not be read.", action: "Fix the app bundle inspection error above, then rerun doctor.", exitCode: nil))
            findings.append(DoctorFinding(id: "extension_running", state: "unknown", message: "The network extension's running state was not checked because the app bundle's system extension folder could not be read.", action: "Fix the app bundle inspection error above, then rerun doctor.", exitCode: nil))
            findings.append(DoctorFinding(id: "filter_snapshot", state: "unknown", message: "The rule snapshot was not checked because the app bundle's system extension folder could not be read.", action: "Fix the app bundle inspection error above, then rerun doctor.", exitCode: nil))
            return
        }
        switch inspection.approvalState {
        case "not-in-build": findings.append(DoctorFinding(id: "extension_approval", state: "ok", message: "This monitor-only build intentionally does not embed the network extension.", action: "Use the firewall build generated from project-netext.yml to diagnose per-process filtering.", exitCode: nil))
        case "approved": findings.append(DoctorFinding(id: "extension_approval", state: "ok", message: "The network extension is approved.", action: "No action needed.", exitCode: nil))
        case "not-approved": findings.append(DoctorFinding(id: "extension_approval", state: "problem", message: "The network extension is not approved or is not installed.", action: "Use a signed firewall build, activate FreeSnitch, and approve the extension in System Settings > Privacy & Security when macOS asks.", exitCode: CLIExitCode.extensionNotApproved.rawValue))
        default: findings.append(DoctorFinding(id: "extension_approval", state: "unknown", message: (["macOS did not provide a reliable network extension approval state."] + (inspection.approvalDetail.isEmpty ? [] : [inspection.approvalDetail])).joined(separator: " "), action: "Run doctor from the signed app bundle on the firewall build and inspect System Settings > Privacy & Security.", exitCode: nil))
        }

        switch inspection.filterConfigurationState {
        case "not-in-build": findings.append(DoctorFinding(id: "filter_configuration", state: "ok", message: "This monitor-only build has no content filter configuration by design.", action: "Use the firewall build when per-process filtering is required.", exitCode: nil))
        case "installed" where inspection.filterEnabledState == "yes": findings.append(DoctorFinding(id: "filter_configuration", state: "ok", message: "The content filter configuration is installed and enabled.", action: "No action needed.", exitCode: nil))
        case "installed": findings.append(DoctorFinding(id: "filter_configuration", state: "problem", message: "The network extension is approved, but the content filter configuration is installed and disabled.", action: "Launch the FreeSnitch GUI once so it can enable the filter configuration, then rerun doctor.", exitCode: CLIExitCode.filterConfigurationMissing.rawValue))
        case "missing": findings.append(DoctorFinding(id: "filter_configuration", state: "problem", message: "The network extension is approved, but no content filter configuration is installed.", action: "Launch the FreeSnitch GUI once; after activation completes it installs the filter configuration. Then rerun doctor.", exitCode: CLIExitCode.filterConfigurationMissing.rawValue))
        default: findings.append(DoctorFinding(id: "filter_configuration", state: "unknown", message: "The content filter configuration could not be read.", action: "Run doctor from the signed firewall build and inspect Network Extension permissions.", exitCode: nil))
        }

        if inspection.approvalState == "not-in-build" {
            findings.append(DoctorFinding(id: "extension_running", state: "ok", message: "No network extension XPC listener is expected in this monitor-only build.", action: "Use the firewall build to test extension XPC.", exitCode: nil))
        } else {
            switch inspection.runningState {
            case "yes":
                findings.append(DoctorFinding(id: "extension_running", state: "ok", message: "The network extension XPC listener is running.", action: "No action needed.", exitCode: nil))
            case "no":
                findings.append(DoctorFinding(id: "extension_running", state: "problem", message: "The network extension is not answering its XPC service.", action: "Approve and activate the extension, ensure the filter configuration is enabled, and rerun doctor.", exitCode: CLIExitCode.extensionNotApproved.rawValue))
            default:
                findings.append(DoctorFinding(id: "extension_running", state: "unknown", message: "The CLI cannot inspect the network extension's direct XPC state on the live shipping setup, so running is unknown.", action: "Do not infer an extension failure from this finding. A helper-mediated extension health query is required for a direct running check.", exitCode: nil))
            }
        }

        if inspection.approvalState == "not-in-build" {
            findings.append(DoctorFinding(id: "filter_snapshot", state: "ok", message: "No network extension snapshot is expected in this monitor-only build.", action: "Use the firewall build to test rule snapshot delivery.", exitCode: nil))
        } else if inspection.snapshotState == "ready" {
            findings.append(DoctorFinding(id: "filter_snapshot", state: "ok", message: "A rule snapshot was delivered over XPC and is ready for filtering.", action: "No action needed.", exitCode: nil))
        } else if inspection.runningState == "yes" {
            findings.append(DoctorFinding(id: "filter_snapshot", state: "problem", message: "The extension is running but has no ready rule snapshot from a trusted client.", action: "Run `freesnitch mode alert` or a rules mutation to deliver a snapshot, then rerun doctor. Filtering remains fail-open until one arrives.", exitCode: CLIExitCode.snapshotMissing.rawValue))
        } else {
            findings.append(DoctorFinding(id: "filter_snapshot", state: "unknown", message: "The CLI cannot query the extension's direct XPC snapshot state on the live shipping setup, so the rule snapshot is unknown.", action: "Do not infer a missing snapshot from this finding. Use a rule mutation to test snapshot delivery; a helper-mediated health query is required for a persistent status check.", exitCode: nil))
        }
    }

    private func appendPFFinding(findings: inout [DoctorFinding], report: PFReport) {
        switch report.valid {
        case "valid", "not-installed": findings.append(DoctorFinding(id: "pf_anchor", state: "ok", message: report.message ?? "The pf anchor is healthy.", action: "No action needed.", exitCode: nil))
        case "invalid": findings.append(DoctorFinding(id: "pf_anchor", state: "problem", message: report.message ?? "The pf anchor is invalid.", action: "Remove or correct the offending rule, then retry the enforcement command. Keep `pkill -x FreeSnitch` available as the emergency fail-open escape hatch.", exitCode: CLIExitCode.pfAnchorFailure.rawValue))
        default: findings.append(DoctorFinding(id: "pf_anchor", state: "unknown", message: report.message ?? "The pf anchor could not be checked.", action: "Run doctor with the necessary local pf permissions, then retry the syntax check.", exitCode: nil))
        }
    }

    private func formatDate(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter.string(from: date)
    }
}
