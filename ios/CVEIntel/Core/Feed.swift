import Foundation

enum Severity: String, CaseIterable, Identifiable {
    case critical = "CRITICAL", high = "HIGH", medium = "MEDIUM", low = "LOW"
    case none = "NONE", unknown = "UNKNOWN"

    var id: String { rawValue }
    init(_ raw: String) { self = Self(rawValue: raw.uppercased()) ?? .unknown }

    var title: String {
        switch self {
        case .critical: return "严重"
        case .high: return "高危"
        case .medium: return "中危"
        case .low: return "低危"
        case .none: return "零分"
        case .unknown: return "未评级"
        }
    }
}

enum FeedOrder: String, CaseIterable, Identifiable {
    case published = "最新发布", updated = "最近更新", score = "CVSS 最高", epss = "EPSS 最高"
    var id: String { rawValue }
}

struct FeedFilter: Equatable {
    var order: FeedOrder = .published
    var severity: Severity?
    var kevOnly = false
    var following = false
    var unread = false
    var term = ""

    var active: Bool {
        severity != nil || kevOnly || following || unread || !term.isEmpty
    }

    func apply(to entries: [CVE], follows: Set<String>, read: Set<String>) -> [CVE] {
        let word = term.trimmingCharacters(in: .whitespacesAndNewlines)
        return entries.filter { item in
            (!kevOnly || item.kev == true)
                && (!following || follows.contains(item.cna))
                && (!unread || !read.contains(item.id))
                && (severity == nil || Severity(item.severity) == severity)
                && (word.isEmpty || item.matches(word))
        }.sorted { left, right in
            switch order {
            case .score where left.cvss != right.cvss: return (left.cvss ?? -1) > (right.cvss ?? -1)
            case .epss where left.epss != right.epss: return (left.epss ?? -1) > (right.epss ?? -1)
            case .updated where left.updated != right.updated:
                return (left.updated ?? .distantPast) > (right.updated ?? .distantPast)
            default:
                if left.published != right.published {
                    return (left.published ?? .distantPast) > (right.published ?? .distantPast)
                }
                return left.id > right.id
            }
        }
    }
}

extension CVE {
    // Keep cached NVD additions across app launches for the same revision only.
    // A changed publication can explicitly remove obsolete products or ratings.
    mutating func preserveSupplement(from other: CVE) {
        guard id == other.id, updated == other.updated || other.cna.isEmpty else { return }
        if cvss == nil {
            cvss = other.cvss
            vector = other.vector
            severity = other.severity
        }
        if summary.isEmpty { summary = other.summary }
        if products.isEmpty { products = other.products }
        cwes = Set(cwes + other.cwes).sorted()
        cpes = Set(cpes + other.cpes).sorted()
        ratings += other.ratings.filter { !ratings.contains($0) }
        references += other.references.filter { !references.contains($0) }
    }

    func matches(_ term: String) -> Bool {
        ([id, title, summary, cna] + cwes + products + cpes).contains { $0.localizedCaseInsensitiveContains(term) }
    }
}

struct FeedPages {
    private(set) var items: [CVE] = []
    private(set) var next: Int?

    mutating func accept(_ page: CVEPage, at offset: Int) {
        if offset == 0 { items.removeAll(keepingCapacity: true) }
        var positions = Dictionary(uniqueKeysWithValues: items.indices.map { (items[$0].id, $0) })
        for item in page.items {
            if let index = positions[item.id] {
                items[index] = item
            } else {
                positions[item.id] = items.count
                items.append(item)
            }
        }
        next = page.next.flatMap { $0 > offset ? $0 : nil }
    }
}
