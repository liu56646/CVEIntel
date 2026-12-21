import Foundation

struct CVE: Codable, Identifiable, Hashable, Sendable {
    let id: String
    var title: String
    var summary: String
    var cna: String
    var published: Date?
    var updated: Date?
    var cvss: Double?
    var vector: String?
    var severity: String
    var kev: Bool?
    var epss: Double?
    var cwes: [String]
    var products: [String]
    var references: [URL]
    var ratings: [String]
    var cpes: [String]
    var solutions: [String]

    init(id: String, title: String = "", summary: String = "", cna: String = "",
         published: Date? = nil, updated: Date? = nil, cvss: Double? = nil,
         vector: String? = nil, severity: String? = nil, kev: Bool? = nil,
         epss: Double? = nil, cwes: [String] = [], products: [String] = [],
         references: [URL] = [], ratings: [String] = [], cpes: [String] = [],
         solutions: [String] = []) {
        self.id = id
        self.title = title
        self.summary = summary
        self.cna = cna
        self.published = published
        self.updated = updated
        self.cvss = cvss
        self.vector = vector
        self.severity = severity?.uppercased() ?? Self.band(cvss)
        self.kev = kev
        self.epss = epss
        self.cwes = cwes
        self.products = products
        self.references = references
        self.ratings = ratings
        self.cpes = cpes
        self.solutions = solutions
    }

    static func isValidID(_ id: String) -> Bool {
        id.range(of: #"\ACVE-[0-9]{4}-[0-9]{4,19}\z"#, options: .regularExpression) != nil
    }

    private static func band(_ score: Double?) -> String {
        guard let score, (0...10).contains(score) else { return "UNKNOWN" }
        switch score {
        case 9...: return "CRITICAL"
        case 7...: return "HIGH"
        case 4...: return "MEDIUM"
        case 0: return "NONE"
        default: return "LOW"
        }
    }
}

struct CNA: Identifiable, Hashable, Sendable {
    let shortName: String
    let name: String
    // Snow and SNOW are two distinct CNA partners.
    var id: String { shortName }
}

struct CVEPage: Sendable {
    let items: [CVE]
    let next: Int?
}

// Provisional summaries can be opened, but must never become offline snapshots.
struct FeedPreview: Sendable {
    let items: [CVE]
    let provisional: Set<String>
}

typealias PageUpdate = @MainActor @Sendable (FeedPreview) -> Void
typealias RecordUpdate = @MainActor @Sendable (CVE) -> Void

enum IntelSource: String, CaseIterable, Sendable {
    case feed = "近期情报", directory = "CNA 目录", record = "CVE 详情"
    case kev = "CISA KEV", epss = "FIRST EPSS", nvd = "NVD"
}

protocol IntelProviding: Sendable {
    func preferCVEServices(_ preferred: Bool) async
    func latest(offset: Int, update: PageUpdate?) async throws -> CVEPage
    func search(_ query: String, offset: Int, update: PageUpdate?) async throws -> CVEPage
    func detail(_ id: String, refresh: Bool, update: RecordUpdate?) async throws -> CVE
    func directory() async throws -> [CNA]
    func check(_ source: IntelSource) async throws -> String
}

enum IntelError: LocalizedError, Equatable {
    case invalidID, invalidData, missing, withdrawn, throttled, http(Int)

    var errorDescription: String? {
        switch self {
        case .invalidID: return "请输入完整 CVE 编号，例如 CVE-2024-3094。"
        case .invalidData: return "数据源返回的内容不完整，请稍后重试。"
        case .missing: return "未找到此编号的公开记录。"
        case .withdrawn: return "此 CVE 已被撤销。"
        case .throttled: return "数据源限制了请求频率，请稍后再试。"
        case .http(let code): return "数据源暂时不可用（HTTP \(code)）。"
        }
    }
}
