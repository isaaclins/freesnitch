import Foundation

struct AggregateSummary: Encodable {
    let requestedLimit: Int
    let topProcesses: [AggregateProcess]
    let topDomains: [AggregateDomain]
    let topCountries: [AggregateCountry]
    let countryData: String
    /// Same as `ConnectionsReport.warning`: the totals come from saved rows (#277).
    var warning: String? = nil
}

struct AggregateProcess: Encodable {
    let name: String
    let processBundleId: String?
    let processPath: String?
    let bytesIn: Int64
    let bytesOut: Int64
    let totalBytes: Int64
}

struct AggregateDomain: Encodable {
    let domain: String
    let bytesIn: Int64
    let bytesOut: Int64
    let totalBytes: Int64
}

struct AggregateCountry: Encodable {
    let country: String
    let countryCode: String
    let bytesIn: Int64
    let bytesOut: Int64
    let totalBytes: Int64
}

extension AggregateSummary {
    /// `freefirewall summary`: Top Processes, Top Domains and Top Countries
    /// from the saved connections and nettop's per-process totals.
    /// Scripts/test_cli_summary.sh checks the totals (#469).
    init(connections saved: [Connection], usage: [ProcessUsage], limit: Int) {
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
        self.init(requestedLimit: limit,
                  topProcesses: Array(topProcesses),
                  topDomains: Array(topDomains),
                  topCountries: Array(topCountries),
                  countryData: topCountries.isEmpty ? "No country metadata was present in helper connection records." : "Country totals use metadata present in helper connection records.")
    }
}
