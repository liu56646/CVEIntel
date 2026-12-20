import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

struct PushNotice: Hashable, Sendable, Identifiable {
    let id: String
    let cna: String
    let severity: String
    let summary: String
    let date: Date

    init?(_ payload: [AnyHashable: Any], date: Date) {
        guard let id = payload["cveId"] as? String, CVE.isValidID(id),
              let cna = payload["cna"] as? String, !cna.isEmpty,
              let severity = payload["severity"] as? String,
              let summary = payload["summary"] as? String,
              let route = payload["route"] as? String,
              route == "cveintel://cve/\(id)" else { return nil }
        self.id = id
        self.cna = cna
        self.severity = severity.uppercased()
        self.summary = summary
        self.date = date
    }
}

enum SubscriptionError: LocalizedError {
    case invalidOrigin, invalidSecret, noDevice, unauthorized, response(Int)
    var errorDescription: String? {
        switch self {
        case .invalidOrigin: return "请输入 Worker 的 HTTPS 根地址，不包含路径、参数或登录信息。"
        case .invalidSecret: return "请填写至少 32 位的同步密钥，不能含空格或换行。"
        case .noDevice: return "尚未取得设备令牌，请稍后重试。"
        case .unauthorized: return "同步密钥不正确，请重新配置。"
        case let .response(code): return "同步失败（HTTP \(code)），请检查 Worker 配置。"
        }
    }
}

struct Subscription: Codable, Equatable, Sendable {
    struct Quiet: Codable, Equatable, Sendable {
        var start: Int
        var end: Int
        var timeZone: String
    }

    struct Rule: Codable, Equatable, Sendable {
        var cna: String
        var minimumScore: Int
        var kevOnly: Bool
        var muted: Bool
    }

    let enabled: Bool
    let deviceToken: String
    let cnas: [String]
    let minimumScore: Int
    let kevOnly: Bool
    let quiet: Quiet?
    let rules: [Rule]

    init(enabled: Bool, deviceToken: String?, cnas: [String],
         minimumScore: Int = 0, kevOnly: Bool = false, quiet: Quiet? = nil, rules: [Rule] = []) {
        self.enabled = enabled
        self.deviceToken = enabled ? deviceToken ?? "" : ""
        self.cnas = enabled ? Array(Set(cnas)).sorted() : []
        self.minimumScore = enabled ? minimumScore : 0
        self.kevOnly = enabled && kevOnly
        self.quiet = enabled ? quiet : nil
        self.rules = enabled ? rules.filter {
            $0.muted || $0.kevOnly || $0.minimumScore > 0
        }.sorted { $0.cna < $1.cna } : []
    }

    static func origin(_ input: String) throws -> String {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let c = URLComponents(string: trimmed),
              c.scheme?.lowercased() == "https", c.host?.isEmpty == false,
              c.user == nil, c.password == nil, c.query == nil, c.fragment == nil,
              c.path.isEmpty || c.path == "/", let host = c.url?.host,
              c.port == nil || c.port == 443 else { throw SubscriptionError.invalidOrigin }
        return "https://\(host.lowercased())"
    }

    static func validate(secret: String) throws {
        guard (32...256).contains(secret.utf8.count),
              secret.utf8.allSatisfy({ (33...126).contains($0) }) else {
            throw SubscriptionError.invalidSecret
        }
    }

    func request(origin: String, secret: String) throws -> URLRequest {
        let base = try Self.origin(origin)
        try Self.validate(secret: secret)
        guard !enabled || !deviceToken.isEmpty else { throw SubscriptionError.noDevice }
        guard let url = URL(string: base + "/v1/subscription") else { throw SubscriptionError.invalidOrigin }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
        request.httpMethod = "PUT"
        request.httpBody = try JSONEncoder().encode(self)
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
        return request
    }
}
