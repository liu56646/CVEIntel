import Foundation

private struct Description: Decodable {
    let lang: String
    let value: String
}

private struct Reference: Decodable {
    let url: String
}

private struct Score: Decodable {
    let baseScore: Double
    let baseSeverity: String?
    let vectorString: String?
}

private struct Rating {
    let version: String
    let score: Score
    let severity: String?

    init?(_ version: String, _ score: Score?, _ level: String? = nil) {
        guard let score, (0...10).contains(score.baseScore) else { return nil }
        self.version = version
        self.score = score
        if version == "2.0" {
            // CVSS 2.0 has three severity bands, without "critical" or "none".
            severity = level ?? (score.baseScore >= 7 ? "HIGH" : score.baseScore >= 4 ? "MEDIUM" : "LOW")
        } else {
            severity = score.baseSeverity ?? level
        }
    }

    var label: String {
        let number = String(format: "%.1f", locale: Locale(identifier: "en_US_POSIX"), score.baseScore)
        return "CVSS:\(version) / \(number)" + (score.vectorString.map { " / \($0)" } ?? "")
    }
}

private struct Configuration: Decodable {
    struct Node: Decodable {
        struct Match: Decodable {
            let vulnerable: Bool
            let criteria: String
        }
        let negate: Bool?
        let cpeMatch: [Match]?
    }
    let negate: Bool?
    let nodes: [Node]

    var affected: [String] {
        guard negate != true else { return [] }
        return nodes.filter { $0.negate != true }.flatMap { $0.cpeMatch ?? [] }
            .filter(\.vulnerable).map(\.criteria)
    }
}

private struct V5Record: Decodable {
    struct Metadata: Decodable {
        let cveId: String
        let state: String
        let assignerShortName: String?
        let datePublished: String?
        let dateUpdated: String?
    }
    struct Containers: Decodable {
        let cna: Container
        let adp: [Container]?
    }
    struct Container: Decodable {
        let title: String?
        let descriptions: [Description]?
        let metrics: [Metric]?
        let affected: [Affected]?
        let references: [Reference]?
        let problemTypes: [Problem]?
        let solutions: [Description]?
        let cpeApplicability: [Configuration]?
    }
    struct Affected: Decodable {
        let vendor: String?
        let product: String?
        let packageName: String?
        let cpes: [String]?
    }
    struct Problem: Decodable {
        struct Weakness: Decodable {
            let cweId: String?
            let description: String?
        }
        let descriptions: [Weakness]
    }
    struct Metric: Decodable {
        let cvssV4_0: Score?
        let cvssV3_1: Score?
        let cvssV3_0: Score?
        let cvssV2_0: Score?
    }

    let cveMetadata: Metadata
    let containers: Containers?

    private enum CodingKeys: CodingKey { case cveMetadata, containers }

    init(from decoder: Decoder) throws {
        let data = try decoder.container(keyedBy: CodingKeys.self)
        cveMetadata = try data.decode(Metadata.self, forKey: .cveMetadata)
        // Withdrawals use a separate container schema. Do not turn one into a
        // generic parse error that could select a stale record from a mirror.
        containers = cveMetadata.state == "PUBLISHED" ? try data.decode(Containers.self, forKey: .containers) : nil
    }
}

private struct NVDResponse: Decodable {
    struct Entry: Decodable {
        let cve: Item
    }
    struct Item: Decodable {
        struct AffectedSource: Decodable { let affectedData: [V5Record.Affected]? }
        struct Weakness: Decodable { let description: [Description] }
        struct Metric: Decodable {
            let cvssData: Score
            let baseSeverity: String?
        }
        // Other keys (for example ssvcV203) carry a different schema.
        struct Metrics: Decodable {
            let cvssMetricV40: [Metric]?
            let cvssMetricV31: [Metric]?
            let cvssMetricV30: [Metric]?
            let cvssMetricV2: [Metric]?

            var ratings: [Rating] {
                let sets = [("4.0", cvssMetricV40), ("3.1", cvssMetricV31),
                            ("3.0", cvssMetricV30), ("2.0", cvssMetricV2)]
                return sets.flatMap { version, metrics -> [Rating] in
                    (metrics ?? []).compactMap { Rating(version, $0.cvssData, $0.baseSeverity) }
                }
            }
        }
        let id: String
        let vulnStatus: String?
        let published: String?
        let lastModified: String?
        let descriptions: [Description]
        let metrics: Metrics?
        let affected: [AffectedSource]?
        let weaknesses: [Weakness]?
        let references: [Reference]?
        let configurations: [Configuration]?
    }
    let startIndex: Int
    let totalResults: Int
    let vulnerabilities: [Entry]
}

enum IntelParsing {
    private static func decode<T: Decodable>(_ type: T.Type, _ data: Data) throws -> T {
        do { return try JSONDecoder().decode(type, from: data) }
        catch { throw IntelError.invalidData }
    }

    private static func date(_ value: String?) -> Date? {
        guard var value else { return nil }
        // NVD dates without a zone are in UTC.
        if !value.hasSuffix("Z") && !value.dropFirst(10).contains(where: { "+-".contains($0) }) {
            value.append("Z")
        }
        let format = ISO8601DateFormatter()
        if value.contains(".") { format.formatOptions.insert(.withFractionalSeconds) }
        return format.date(from: value)
    }

    private static func summary(_ descriptions: [Description]) -> String {
        let choices = descriptions.filter { !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        let preferred = choices.first { $0.lang.lowercased().hasPrefix("zh") }
            ?? choices.first { $0.lang.lowercased().hasPrefix("en") } ?? choices.first
        return preferred?.value.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    }

    private static func links(_ sources: [Reference]) -> [URL] {
        var seen = Set<URL>()
        return sources.compactMap { item in
            guard let url = URL(string: item.url),
                  ["https", "http"].contains(url.scheme?.lowercased() ?? ""),
                  url.host?.isEmpty == false, url.user == nil, url.password == nil,
                  seen.insert(url).inserted else { return nil }
            return url
        }
    }

    private static func weaknesses(_ descriptions: [String]) -> [String] {
        let codes = descriptions.compactMap { value -> String? in
            guard let range = value.range(of: #"\bCWE-[0-9]+\b"#, options: .regularExpression) else { return nil }
            return String(value[range])
        }
        return Set(codes).sorted()
    }

    private static func products(_ values: [V5Record.Affected]) -> [String] {
        let names = values.compactMap { affected -> String? in
            let fields = [affected.vendor, affected.product ?? affected.packageName]
                .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !["n/a", "unknown", ""].contains($0.lowercased()) }
            guard !fields.isEmpty else { return nil }
            return fields.joined(separator: " · ")
        }
        return Set(names).sorted()
    }

    static func record(_ data: Data, expected id: String) throws -> CVE {
        let record = try decode(V5Record.self, data)
        let meta = record.cveMetadata
        guard meta.cveId == id else { throw IntelError.invalidData }
        if meta.state == "REJECTED" { throw IntelError.withdrawn }
        guard let containers = record.containers else { throw IntelError.missing }
        let cna = containers.cna
        let sources = [cna] + (containers.adp ?? [])
        // Prefer the issuer's own assessment, then additional providers.
        let ratings = sources.flatMap { source -> [Rating] in
            let metrics = source.metrics ?? []
            return metrics.compactMap { Rating("4.0", $0.cvssV4_0) }
                + metrics.compactMap { Rating("3.1", $0.cvssV3_1) }
                + metrics.compactMap { Rating("3.0", $0.cvssV3_0) }
                + metrics.compactMap { Rating("2.0", $0.cvssV2_0) }
        }
        let score = ratings.first?.score
        let cpes = sources.flatMap { $0.affected ?? [] }.flatMap { $0.cpes ?? [] }
            + sources.flatMap { $0.cpeApplicability ?? [] }.flatMap(\.affected)
        let solutions = sources.flatMap { $0.solutions ?? [] }.map { $0.value.trimmingCharacters(in: .whitespacesAndNewlines) }
        var seen = Set<String>()
        let problems = sources.flatMap { $0.problemTypes ?? [] }.flatMap(\.descriptions)
        let text = summary(cna.descriptions ?? [])
        let heading = (cna.title ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        return CVE(
            id: id, title: heading.isEmpty ? String(text.prefix(110)) : heading, summary: text,
            cna: meta.assignerShortName ?? "", published: date(meta.datePublished), updated: date(meta.dateUpdated),
            cvss: score?.baseScore, vector: score?.vectorString, severity: ratings.first?.severity,
            cwes: weaknesses(problems.compactMap { $0.cweId ?? $0.description }),
            products: products(cna.affected ?? []), references: links(sources.flatMap { $0.references ?? [] }),
            ratings: ratings.map(\.label).filter { seen.insert($0).inserted },
            cpes: Set(cpes.filter { $0.hasPrefix("cpe:") }).sorted(),
            solutions: Set(solutions.filter { !$0.isEmpty }).sorted()
        )
    }

    static func recentSummaries(_ data: Data) throws -> [CVE] {
        // Decode optional fields independently. An invalid title/score should
        // not hide other records, and booleans are not valid CVSS numbers.
        struct Index: Decodable {
            struct Row: Decodable {
                enum Key: String, CodingKey { case id, title, product, publishedAt, modifiedAt, cvss }
                let value: CVE?

                init(from decoder: Decoder) throws {
                    guard let row = try? decoder.container(keyedBy: Key.self),
                          let id = try? row.decode(String.self, forKey: .id), CVE.isValidID(id) else {
                        value = nil
                        return
                    }
                    func text(_ key: Key) -> String? {
                        try? row.decode(String.self, forKey: key).trimmingCharacters(in: .whitespacesAndNewlines)
                    }
                    let score = try? row.decode(Double.self, forKey: .cvss)
                    let product = text(.product) ?? ""
                    value = CVE(id: id, title: text(.title) ?? "",
                                published: IntelParsing.date(text(.publishedAt)),
                                updated: IntelParsing.date(text(.modifiedAt)),
                                cvss: score.flatMap { (0...10).contains($0) ? $0 : nil },
                                products: product.isEmpty ? [] : [product])
                }
            }
            let items: [Row]
        }
        var seen = Set<String>()
        let results = try decode(Index.self, data).items.compactMap(\.value).filter { seen.insert($0.id).inserted }
        guard !results.isEmpty else { throw IntelError.invalidData }
        return Array(results.prefix(100))
    }

    static func searchPage(_ data: Data, offset: Int) throws -> CVEPage {
        let response = try decode(NVDResponse.self, data)
        guard response.startIndex == offset, response.totalResults >= 0 else { throw IntelError.invalidData }
        var seen = Set<String>()
        let items = response.vulnerabilities.compactMap { entry -> CVE? in
            let item = entry.cve
            guard item.vulnStatus != "Rejected", CVE.isValidID(item.id),
                  seen.insert(item.id).inserted else { return nil }
            let ratings = item.metrics?.ratings ?? []
            var labels = Set<String>()
            let affected = (item.affected ?? []).flatMap { $0.affectedData ?? [] }
            let cpes = (item.configurations ?? []).flatMap(\.affected) + affected.flatMap { $0.cpes ?? [] }
            let text = summary(item.descriptions)
            let problems = (item.weaknesses ?? []).flatMap(\.description).map(\.value)
            // sourceIdentifier is typically an email address, not a CNA short name.
            return CVE(
                id: item.id, title: String(text.prefix(110)), summary: text,
                published: date(item.published), updated: date(item.lastModified),
                cvss: ratings.first?.score.baseScore, vector: ratings.first?.score.vectorString,
                severity: ratings.first?.severity,
                cwes: weaknesses(problems), products: products(affected), references: links(item.references ?? []),
                ratings: ratings.map(\.label).filter { labels.insert($0).inserted },
                cpes: Set(cpes.filter { $0.hasPrefix("cpe:") }).sorted()
            )
        }
        let end = offset + response.vulnerabilities.count
        return CVEPage(items: items, next: end > offset && end < response.totalResults ? end : nil)
    }

    static func directory(_ data: Data) throws -> [CNA] {
        struct Partner: Decodable {
            let shortName: String
            let organizationName: String
        }
        var seen = Set<String>()
        let entries = try decode([Partner].self, data).compactMap { partner -> CNA? in
            let name = partner.shortName.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty, seen.insert(name).inserted else { return nil }
            return CNA(shortName: name, name: partner.organizationName)
        }
        guard !entries.isEmpty else { throw IntelError.invalidData }
        return entries.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    static func kev(_ data: Data) throws -> Set<String> {
        struct Catalog: Decodable {
            struct Entry: Decodable { let cveID: String }
            let count: Int
            let vulnerabilities: [Entry]
        }
        let catalog = try decode(Catalog.self, data)
        guard catalog.count > 0, catalog.count == catalog.vulnerabilities.count else { throw IntelError.invalidData }
        let ids = Set(catalog.vulnerabilities.map(\.cveID))
        guard ids.allSatisfy(CVE.isValidID) else { throw IntelError.invalidData }
        return ids
    }

    static func epss(_ data: Data) throws -> [String: Double] {
        struct Response: Decodable {
            struct Entry: Decodable {
                let cve: String
                let epss: String
            }
            let status: String
            let data: [Entry]
        }
        let response = try decode(Response.self, data)
        guard response.status == "OK" else { throw IntelError.invalidData }
        var values: [String: Double] = [:]
        for item in response.data {
            if let value = Double(item.epss), (0...1).contains(value) { values[item.cve] = value }
        }
        return values
    }

    /// A ranged response can end in the middle of a record. Decode only whole
    /// top-level batches, respecting string escapes and nested objects.
    static func newIDs(_ bytes: Data) throws -> [String] {
        struct Batch: Decodable {
            struct Entry: Decodable { let cveId: String }
            let new: [Entry]
        }
        guard bytes.first(where: { $0 > 32 }) == 91 else { throw IntelError.invalidData }
        var depth = 0, end = 0
        var inString = false, escaped = false
        for (index, byte) in bytes.enumerated() {
            if escaped { escaped = false }
            else if inString && byte == 92 { escaped = true }
            else if byte == 34 { inString.toggle() }
            else if !inString && byte == 123 { depth += 1 }
            else if !inString && byte == 125 {
                depth -= 1
                if depth == 0 { end = index + 1 }
            }
        }
        guard end > 0 else { return [] }
        var prefix = Data(bytes.prefix(end))
        prefix.append(93)
        let batches = try decode([Batch].self, prefix)
        var seen = Set<String>()
        return batches.flatMap(\.new).map(\.cveId).filter { CVE.isValidID($0) && seen.insert($0).inserted }
    }
}
