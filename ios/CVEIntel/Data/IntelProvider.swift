import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

actor IntelProvider: IntelProviding {
    typealias Fetch = @Sendable (URLRequest) async throws -> Data

    private static let raw = "https://raw.githubusercontent.com/CVEProject"
    private static let records = "\(raw)/cvelistV5/main/cves"
    private static let pageSize = 12
    private let fetch: Fetch
    private var recent: [CVE] = []
    private var catalog: (ids: Set<String>, expiry: Date)?
    private var catalogTask: Task<Set<String>, Error>?
    private var records: [String: (value: CVE, expiry: Date)] = [:]
    private var pendingRecords: [String: Task<CVE, Error>] = [:]
    private var scores: [String: (value: Double?, expiry: Date)] = [:]
    private var pendingScores: [String: Task<[String: Double], Error>] = [:]
    private var sourceVersion = 0
    private var nvdRequests: [Date] = []
    private var searchExtras: [CVE] = []
    private var preferServices = false
    private var rawUnavailableUntil = Date.distantPast

    private static let session: URLSession = {
        // No on-disk history of searches, record lookups or reference URLs.
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpMaximumConnectionsPerHost = 6
        config.timeoutIntervalForResource = 22
        return URLSession(configuration: config)
    }()

    init() {
        fetch = { request in
            let (data, response) = try await Self.session.data(for: request)
            guard let http = response as? HTTPURLResponse else { throw IntelError.invalidData }
            switch http.statusCode {
            case 200, 206: return data
            case 404: throw IntelError.missing
            case 429: throw IntelError.throttled
            default: throw IntelError.http(http.statusCode)
            }
        }
    }

    init(fetch: @escaping Fetch) {
        self.fetch = fetch
    }

    func preferCVEServices(_ preferred: Bool) async {
        guard preferred != preferServices else { return }
        sourceVersion += 1
        records.removeAll()
        pendingRecords.removeAll()
        preferServices = preferred
        rawUnavailableUntil = .distantPast
    }

    private func get(_ url: String, prefix: Int? = nil, timeout: TimeInterval = 12) async throws -> Data {
        try Task.checkCancellation()
        guard let url = URL(string: url) else { throw IntelError.invalidData }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        if url.host == "api.github.com" {
            request.setValue("application/vnd.github.raw+json", forHTTPHeaderField: "Accept")
        }
        if let prefix {
            request.setValue("bytes=0-\(prefix - 1)", forHTTPHeaderField: "Range")
            request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        }
        return try await fetch(request)
    }

    func directory() async throws -> [CNA] {
        let file = "src/assets/data/CNAsList.json"
        let mirror = "https://cdn.jsdelivr.net/gh/CVEProject/cve-website@main/\(file)"
        let original = "\(Self.raw)/cve-website/main/\(file)"
        let api = "https://api.github.com/repos/CVEProject/cve-website/contents/\(file)"
        let preferred = rawUnavailableUntil > Date() ? [mirror] : [mirror, original]
        for url in preferred {
            do { return try await IntelParsing.directory(get(url, timeout: 2.5)) }
            catch { try Task.checkCancellation() }
        }
        return try await IntelParsing.directory(get(api, timeout: 6))
    }

    func latest(offset: Int, update: PageUpdate? = nil) async throws -> CVEPage {
        guard offset >= 0 else { throw IntelError.invalidData }
        let refresh = offset == 0 || recent.isEmpty
        let snapshot = refresh ? try await recentIndex() : recent
        let rows = Array(snapshot.dropFirst(offset).prefix(Self.pageSize))
        let end = offset + rows.count
        let result = try await page(rows, next: end < snapshot.count ? end : nil, update: update)
        // Preserve the previous pagination snapshot when a refresh fails.
        if refresh { recent = snapshot }
        return result
    }

    private func recentIndex() async throws -> [CVE] {
        // Prefer a compact index containing usable titles, not just identifiers.
        do {
            let data = try await get("https://cve.now/api/v1/cves?limit=100", timeout: 4)
            return try IntelParsing.recentSummaries(data)
        } catch { try Task.checkCancellation() }
        if rawUnavailableUntil <= Date() {
            do { return try await deltaIndex().map { CVE(id: $0) } }
            catch {
                try Task.checkCancellation()
                rawUnavailableUntil = Date().addingTimeInterval(300)
            }
        }
        let api = "https://api.github.com/repos/CVEProject/cvelistV5/contents/cves/deltaLog.json"
        let ids = try await IntelParsing.newIDs(get(api, prefix: 65_536, timeout: 6))
        guard !ids.isEmpty else { throw IntelError.invalidData }
        return ids.prefix(240).map { CVE(id: $0) }
    }

    private func deltaIndex() async throws -> [String] {
        // deltaLog.json is tens of MB. Only fetch its newest batches. A
        // bulk update can occupy the first range without adding new IDs.
        var ids: [String] = []
        for size in [524_288, 2_097_152, 8_388_608] {
            let data = try await get("\(Self.records)/deltaLog.json", prefix: size, timeout: 4)
            ids = try IntelParsing.newIDs(data)
            if ids.count >= Self.pageSize * 2 || data.count < size { break }
        }
        guard !ids.isEmpty else { throw IntelError.invalidData }
        return Array(ids.prefix(240))
    }

    func search(_ query: String, offset: Int, update: PageUpdate? = nil) async throws -> CVEPage {
        let term = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !term.isEmpty, offset >= 0 else { return CVEPage(items: [], next: nil) }
        let id = term.uppercased()
        if CVE.isValidID(id) {
            guard offset == 0 else { return CVEPage(items: [], next: nil) }
            let match = try await page([CVE(id: id)], next: nil, update: update)
            guard !match.items.isEmpty else { throw IntelError.withdrawn }
            return match
        }

        let nvd = try await nvdPage(term, offset: offset)
        try Task.checkCancellation()
        // Keep only the last four search pages for supplemental fields.
        searchExtras = Array((nvd.items + searchExtras).prefix(4 * Self.pageSize))
        return try await page(nvd.items, next: nvd.next, allowNVDFallback: true, update: update)
    }

    private func nvdPage(_ term: String, offset: Int, limit: Int = pageSize) async throws -> CVEPage {
        let id = term.uppercased()
        // NVD's public endpoint allows five requests in a rolling 30 seconds.
        nvdRequests.removeAll { $0.timeIntervalSinceNow < -30 }
        guard nvdRequests.count < 5 else { throw IntelError.throttled }
        guard var url = URLComponents(string: "https://services.nvd.nist.gov/rest/json/cves/2.0") else {
            throw IntelError.invalidData
        }
        let isCWE = id.range(of: #"\ACWE-[0-9]+\z"#, options: .regularExpression) != nil
        url.queryItems = [
            isCWE ? URLQueryItem(name: "cweId", value: id) : URLQueryItem(name: "keywordSearch", value: term),
            URLQueryItem(name: "resultsPerPage", value: String(limit)),
            URLQueryItem(name: "startIndex", value: String(offset)),
            URLQueryItem(name: "noRejected", value: nil)
        ]
        url.percentEncodedQuery = url.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B")
        guard let address = url.string else { throw IntelError.invalidData }
        nvdRequests.append(Date())
        let response = try await get(address)
        return try IntelParsing.searchPage(response, offset: offset)
    }

    func detail(_ id: String, refresh: Bool = false, update: RecordUpdate? = nil) async throws -> CVE {
        let id = id.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard CVE.isValidID(id) else { throw IntelError.invalidID }
        async let kev = try? knownExploited()
        async let epss = try? probabilities([id], refresh: refresh)
        let item = try await record(id, refresh: refresh)
        try Task.checkCancellation()
        if let update {
            let initial = try enriched(item, signals: (nil, nil))
            await update(initial)
        }
        return try await enriched(item, signals: (kev, epss))
    }

    private func record(_ id: String, refresh: Bool = false) async throws -> CVE {
        try Task.checkCancellation()
        if let task = pendingRecords[id] { return try await task.value }
        if !refresh, let hit = records[id], hit.expiry > Date() { return hit.value }
        let version = sourceVersion
        let task = Task { try await fetchRecord(id) }
        pendingRecords[id] = task
        defer { if version == sourceVersion { pendingRecords[id] = nil } }
        // Only cache verified V5 records. A refresh must invalidate the old
        // version even if the publisher now returns REJECTED.
        records[id] = nil
        let value = try await task.value
        if version == sourceVersion {
            if records.count >= Self.pageSize * 4, let oldest = records.min(by: { $0.value.expiry < $1.value.expiry }) {
                records[oldest.key] = nil
            }
            records[id] = (value, Date().addingTimeInterval(90))
        }
        return value
    }

    private func fetchRecord(_ id: String) async throws -> CVE {
        // Always build a known-host URL from a validated identifier. Never
        // follow links embedded in descriptions or a remote delta entry.
        let year = id.dropFirst(4).prefix(4)
        let bucket = id.dropFirst(9).dropLast(3)
        let github = "\(Self.records)/\(year)/\(bucket)xxx/\(id).json"
        let services = "https://cveawg.mitre.org/api/cve/\(id)"
        let useServices = preferServices || rawUnavailableUntil > Date()
        let (primary, backup) = useServices ? (services, github) : (github, services)
        do {
            return try await IntelParsing.record(get(primary, timeout: useServices ? 7 : 2.5), expected: id)
        } catch IntelError.withdrawn {
            throw IntelError.withdrawn
        } catch {
            if !useServices, (error as? URLError)?.code == .timedOut {
                rawUnavailableUntil = Date().addingTimeInterval(300)
            }
            let data = try await get(backup, timeout: useServices ? 4 : 9)
            return try IntelParsing.record(data, expected: id)
        }
    }

    private typealias Risk = (kev: Set<String>?, epss: [String: Double]?)

    private enum PageEvent: Sendable {
        case record(String, Result<CVE, Error>)
        case catalog(Set<String>?)
        case probabilities([String: Double]?)
    }

    private func page(_ rows: [CVE], next: Int?, allowNVDFallback: Bool = false,
                      update: PageUpdate?) async throws -> CVEPage {
        try Task.checkCancellation()
        guard !rows.isEmpty else { return CVEPage(items: [], next: next) }
        let ids = rows.map(\.id)
        let summaries = rows.filter { !$0.title.isEmpty || $0.cvss != nil || allowNVDFallback }
        var pending = Set(summaries.map(\.id))
        var items = Dictionary(uniqueKeysWithValues: summaries.map { ($0.id, $0) })
        var signals: Risk = (nil, nil)
        var failure: Error?
        if let update, !summaries.isEmpty {
            await update(FeedPreview(items: summaries, provisional: pending))
        }
        return try await withThrowingTaskGroup(of: PageEvent.self) { group in
            group.addTask { .catalog(try? await self.knownExploited()) }
            group.addTask { .probabilities(try? await self.probabilities(ids)) }
            for id in ids {
                group.addTask {
                    do { return .record(id, .success(try await self.record(id, refresh: true))) }
                    catch { return .record(id, .failure(error)) }
                }
            }
            var remaining = ids.count
            for try await event in group {
                try Task.checkCancellation()
                var publish = true
                switch event {
                case .record(let id, let result):
                    remaining -= 1
                    pending.remove(id)
                    switch result {
                    case .success(let record):
                        items[id] = record
                        // Publish the first verified row immediately, then small
                        // batches to avoid re-sorting the list on every response.
                        publish = remaining == ids.count - 1 || remaining.isMultiple(of: 4)
                    case .failure(IntelError.withdrawn):
                        items[id] = nil
                    case .failure(let error):
                        if !allowNVDFallback { items[id] = nil }
                        failure = error
                    }
                case .catalog(let values):
                    signals.kev = values
                case .probabilities(let values):
                    signals.epss = values
                }
                if remaining == 0, items.isEmpty, let failure { throw failure }
                if publish, let update {
                    let values = try ordered(ids, items, signals)
                    let preview = FeedPreview(items: values, provisional: pending)
                    await update(preview)
                }
            }
            try Task.checkCancellation()
            return try CVEPage(items: ordered(ids, items, signals), next: next)
        }
    }

    private func ordered(_ ids: [String], _ items: [String: CVE], _ signals: Risk) throws -> [CVE] {
        try ids.compactMap { items[$0] }.map { try enriched($0, signals: signals) }
    }

    private func fetchProbabilities(_ ids: [String]) async throws -> [String: Double] {
        let query = ids.joined(separator: ",")
        let data = try await get("https://api.first.org/data/v1/epss?cve=\(query)", timeout: 6)
        return try IntelParsing.epss(data)
    }

    private func probabilities(_ ids: [String], refresh: Bool = false) async throws -> [String: Double] {
        // A tap while a page is loading can join its batch. Cache a successful
        // empty result as "not scored yet", but never cache a network error.
        if let id = ids.first, ids.count == 1 {
            if let pending = pendingScores[id] { return try await pending.value }
            if !refresh, let hit = scores[id], hit.expiry > Date() {
                return hit.value.map { [id: $0] } ?? [:]
            }
        }
        let task = Task { try await fetchProbabilities(ids) }
        let owned = ids.filter { pendingScores[$0] == nil }
        for id in owned { pendingScores[id] = task }
        defer { for id in owned { pendingScores[id] = nil } }
        let result = try await task.value
        scores = scores.filter { $0.value.expiry > Date() }
        if scores.count + ids.count > Self.pageSize * 4 { scores.removeAll() }
        let expiry = Date().addingTimeInterval(90)
        for id in ids { scores[id] = (result[id], expiry) }
        return result
    }

    private func knownExploited() async throws -> Set<String> {
        if let catalog, catalog.expiry > Date() { return catalog.ids }
        if let catalogTask { return try await catalogTask.value }
        let task = Task { try await fetchCatalog() }
        catalogTask = task
        defer { catalogTask = nil }
        let ids = try await task.value
        catalog = (ids, Date().addingTimeInterval(3600))
        return ids
    }

    private func fetchCatalog() async throws -> Set<String> {
        let primary = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        let mirror = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
        let ids: Set<String>
        do {
            ids = try await IntelParsing.kev(get(primary, timeout: 6))
        } catch {
            ids = try await IntelParsing.kev(get(mirror, timeout: 6))
        }
        return ids
    }

    // Probes are independent. Checking the NVD endpoint should not fan out
    // into a page of V5, KEV and EPSS lookups.
    func check(_ source: IntelSource) async throws -> String {
        let sample = "CVE-2024-3094"
        switch source {
        case .feed: return try await "\(recentIndex().count) 条索引"
        case .directory: return try await "\(directory().count) 个机构"
        case .record: return try await record(sample, refresh: true).id
        case .kev: return try await "\(knownExploited().count) 条"
        case .epss: return try await fetchProbabilities([sample])[sample] == nil ? "暂无评分" : "可用"
        case .nvd:
            _ = try await nvdPage("xz", offset: 0, limit: 1)
            return "可用"
        }
    }

    private func enriched(_ item: CVE, signals: Risk) throws -> CVE {
        try Task.checkCancellation()
        var result = item
        result.kev = signals.kev?.contains(item.id)
        result.epss = signals.epss?[item.id]
        if let extra = searchExtras.first(where: { $0.id == item.id }) {
            if result.cvss == nil {
                result.cvss = extra.cvss
                result.vector = extra.vector
                result.severity = extra.severity
            }
            if result.summary.isEmpty { result.summary = extra.summary }
            result.cwes = Set(item.cwes + extra.cwes).sorted()
            result.cpes = Set(item.cpes + extra.cpes).sorted()
            result.products = Set(item.products + extra.products).sorted()
            result.ratings += extra.ratings.filter { !item.ratings.contains($0) }
            result.references += extra.references.filter { !item.references.contains($0) }
        }
        return result
    }
}
