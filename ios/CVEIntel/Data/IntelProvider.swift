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
    private var recentIDs: [String] = []
    private var catalog: (ids: Set<String>, expiry: Date)?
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
        preferServices = preferred
        rawUnavailableUntil = .distantPast
    }

    private func get(_ url: String, prefix: Int? = nil, timeout: TimeInterval = 12) async throws -> Data {
        try Task.checkCancellation()
        guard let url = URL(string: url) else { throw IntelError.invalidData }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        if let prefix {
            request.setValue("bytes=0-\(prefix - 1)", forHTTPHeaderField: "Range")
            request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        }
        return try await fetch(request)
    }

    func directory() async throws -> [CNA] {
        if rawUnavailableUntil <= Date() {
            do {
                return try await IntelParsing.directory(get("\(Self.raw)/cve-website/main/src/assets/data/CNAsList.json", timeout: 4))
            } catch { try Task.checkCancellation() }
        }
        return try await IntelParsing.directory(get("https://cdn.jsdelivr.net/gh/CVEProject/cve-website@main/src/assets/data/CNAsList.json"))
    }

    func latest(offset: Int) async throws -> CVEPage {
        guard offset >= 0 else { throw IntelError.invalidData }
        let refresh = offset == 0 || recentIDs.isEmpty
        let snapshot = refresh ? try await recentIndex() : recentIDs
        let ids = Array(snapshot.dropFirst(offset).prefix(Self.pageSize))
        let end = offset + ids.count
        let result = try await page(ids, next: end < snapshot.count ? end : nil)
        // Preserve the previous pagination snapshot when a refresh fails.
        if refresh { recentIDs = snapshot }
        return result
    }

    private func recentIndex() async throws -> [String] {
        if rawUnavailableUntil <= Date() {
            do { return try await deltaIndex() }
            catch {
                try Task.checkCancellation()
                rawUnavailableUntil = Date().addingTimeInterval(300)
            }
        }
        // Use only validated identifiers from the fallback. Fetch the actual
        // records from CVE Services so withdrawn entries are still excluded.
        do {
            let data = try await get("https://cve.now/api/v1/cves?limit=100", timeout: 8)
            struct Index: Decodable {
                struct Item: Decodable { let id: String }
                let items: [Item]
            }
            var seen = Set<String>()
            let ids = try JSONDecoder().decode(Index.self, from: data).items.map(\.id)
                .filter { CVE.isValidID($0) && seen.insert($0).inserted }
            guard !ids.isEmpty else { throw IntelError.invalidData }
            return ids
        } catch {
            try Task.checkCancellation()
            var request = URLRequest(url: URL(string: "https://api.github.com/repos/CVEProject/cvelistV5/contents/cves/deltaLog.json")!)
            request.setValue("application/vnd.github.raw+json", forHTTPHeaderField: "Accept")
            request.setValue("bytes=0-65535", forHTTPHeaderField: "Range")
            request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
            let ids = try await IntelParsing.newIDs(fetch(request))
            guard !ids.isEmpty else { throw IntelError.invalidData }
            return Array(ids.prefix(240))
        }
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

    func search(_ query: String, offset: Int) async throws -> CVEPage {
        let term = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !term.isEmpty, offset >= 0 else { return CVEPage(items: [], next: nil) }
        let id = term.uppercased()
        if CVE.isValidID(id) {
            guard offset == 0 else { return CVEPage(items: [], next: nil) }
            return try await CVEPage(items: [detail(id)], next: nil)
        }

        // NVD's public endpoint allows five requests in a rolling 30 seconds.
        nvdRequests.removeAll { $0.timeIntervalSinceNow < -30 }
        guard nvdRequests.count < 5 else { throw IntelError.throttled }
        guard var url = URLComponents(string: "https://services.nvd.nist.gov/rest/json/cves/2.0") else {
            throw IntelError.invalidData
        }
        let isCWE = id.range(of: #"\ACWE-[0-9]+\z"#, options: .regularExpression) != nil
        url.queryItems = [
            isCWE ? URLQueryItem(name: "cweId", value: id) : URLQueryItem(name: "keywordSearch", value: term),
            URLQueryItem(name: "resultsPerPage", value: String(Self.pageSize)),
            URLQueryItem(name: "startIndex", value: String(offset)),
            URLQueryItem(name: "noRejected", value: nil)
        ]
        url.percentEncodedQuery = url.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B")
        guard let address = url.string else { throw IntelError.invalidData }
        nvdRequests.append(Date())
        let response = try await get(address)
        let nvd = try IntelParsing.searchPage(response, offset: offset)
        // Preserve data already returned by NVD for the detail screen without
        // issuing a per-result NVD query. Keep only the last four search pages.
        searchExtras = Array((nvd.items + searchExtras).prefix(4 * Self.pageSize))
        let fallback = Dictionary(uniqueKeysWithValues: nvd.items.map { ($0.id, $0) })
        return try await page(nvd.items.map(\.id), fallback: fallback, next: nvd.next)
    }

    func detail(_ id: String) async throws -> CVE {
        let id = id.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard CVE.isValidID(id) else { throw IntelError.invalidID }
        async let signals = risk([id])
        let item = try await record(id)
        return try await enriched(item, signals: signals)
    }

    private func record(_ id: String) async throws -> CVE {
        // Always build a known-host URL from a validated identifier. Never
        // follow links embedded in descriptions or a remote delta entry.
        let year = id.dropFirst(4).prefix(4)
        let bucket = id.dropFirst(9).dropLast(3)
        let github = "\(Self.records)/\(year)/\(bucket)xxx/\(id).json"
        let services = "https://cveawg.mitre.org/api/cve/\(id)"
        let useServices = preferServices || rawUnavailableUntil > Date()
        let (primary, backup) = useServices ? (services, github) : (github, services)
        do {
            return try await IntelParsing.record(get(primary, timeout: useServices ? 9 : 4), expected: id)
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

    private func page(_ ids: [String], fallback: [String: CVE] = [:], next: Int?) async throws -> CVEPage {
        guard !ids.isEmpty else { return CVEPage(items: [], next: next) }
        async let signals = risk(ids)
        var items: [String: CVE] = [:]
        var failure: Error?
        await withTaskGroup(of: (String, Result<CVE, Error>).self) { group in
            for id in ids {
                group.addTask {
                    do { return (id, .success(try await self.record(id))) }
                    catch { return (id, .failure(error)) }
                }
            }
            for await (id, result) in group {
                switch result {
                case .success(let record):
                    items[id] = record
                case .failure(IntelError.withdrawn):
                    continue
                case .failure(let error):
                    items[id] = fallback[id]
                    failure = error
                }
            }
        }
        try Task.checkCancellation()
        if items.isEmpty, let failure { throw failure }
        let riskValues = await signals
        let results = try ids.compactMap { items[$0] }.map { try enriched($0, signals: riskValues) }
        return CVEPage(items: results, next: next)
    }

    private typealias Risk = (kev: Set<String>?, epss: [String: Double]?)

    private func risk(_ ids: [String]) async -> Risk {
        async let kev = try? knownExploited()
        let query = ids.joined(separator: ",")
        let data = try? await get("https://api.first.org/data/v1/epss?cve=\(query)", timeout: 8)
        return await (kev, data.flatMap { try? IntelParsing.epss($0) })
    }

    private func knownExploited() async throws -> Set<String> {
        if let catalog, catalog.expiry > Date() { return catalog.ids }
        let primary = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        let mirror = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
        let ids: Set<String>
        do {
            ids = try await IntelParsing.kev(get(primary, timeout: 6))
        } catch {
            ids = try await IntelParsing.kev(get(mirror, timeout: 6))
        }
        catalog = (ids, Date().addingTimeInterval(3600))
        return ids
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
