import XCTest
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
@testable import CVEIntel

private func fixture(_ id: String, state: String = "PUBLISHED") -> Data {
    Data("""
    {
      "cveMetadata": {
        "state":"\(state)", "cveId":"\(id)", "assignerShortName":"Example",
        "datePublished":"2024-01-02T00:00:00Z", "dateUpdated":"2024-01-02T00:00:00.123Z"
      },
      "containers": {
        "cna": {
          "title":"Example update",
          "descriptions":[{"lang":"en","value":"Description"},{"lang":"zh-CN","value":"说明"}],
          "metrics":[{"cvssV3_1":{"baseScore":7.4}},{"cvssV4_0":{"baseScore":9.3,"vectorString":"CVSS:4.0"}}],
          "affected":[{"vendor":"Example","product":"Widget","cpes":["cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*"]}],
          "solutions":[{"lang":"en","value":"Update to version 2."}],
          "references":[{"url":"https://example.org/notice"},{"url":"file:///local"},{"url":"other://test"}],
          "problemTypes":[{"descriptions":[{"cweId":"CWE-79"}]}]
        },
        "adp":[{
          "problemTypes":[{"descriptions":[{"description":"CWE-79 sample"},{"description":"CWE-20"}]}],
          "metrics":[{"cvssV4_0":{"baseScore":10.0}}],
          "references":[{"url":"https://example.org/notice"},{"url":"https://example.com/"}]
        }]
      }
    }
    """.utf8)
}

private actor FeedServer {
    var paths: [String] = []
    var riskQueries: [String] = []
    var range: String?

    func load(_ request: URLRequest) throws -> Data {
        let url = try XCTUnwrap(request.url)
        paths.append(url.path)
        switch url.lastPathComponent {
        case "deltaLog.json":
            range = request.value(forHTTPHeaderField: "Range")
            let ids = (1000...1012).map { "{\"cveId\":\"CVE-2024-\($0)\"}" }
            return Data("[{\"new\":[\(ids.joined(separator: ","))]}]".utf8)
        case "known_exploited_vulnerabilities.json":
            return Data(#"{"count":1,"vulnerabilities":[{"cveID":"CVE-2024-1000"}]}"#.utf8)
        case "epss":
            riskQueries.append(url.query ?? "")
            return Data(#"{"status":"OK","data":[{"cve":"CVE-2024-1000","epss":"0.013"}]}"#.utf8)
        default:
            return fixture(url.deletingPathExtension().lastPathComponent)
        }
    }
}

// Keep requests and UI callbacks on the same actor. The tests can inspect
// the state at first paint without guessing the order of the later responses.
@MainActor private final class PreviewServer {
    let id = "CVE-2024-3001"
    let other = "CVE-2024-3002"
    var withdrawn = Set<String>()
    private(set) var requests: [URL] = []

    func load(_ request: URLRequest) throws -> Data {
        let url = try XCTUnwrap(request.url)
        requests.append(url)
        switch url.host {
        case "cve.now":
            return Data("""
            {"items":[{"id":"\(id)","title":"Unverified title","kev":false},
                      {"id":"\(other)","title":"Another title","cvss":7.1}]}
            """.utf8)
        case "services.nvd.nist.gov":
            return Data("""
            {"startIndex":0,"totalResults":2,"vulnerabilities":[{"cve":{
              "id":"\(id)","descriptions":[{"lang":"en","value":"NVD preview"}],
              "weaknesses":[{"description":[{"lang":"en","value":"CWE-89"}]}]
            }}]}
            """.utf8)
        case "www.cisa.gov":
            return Data(#"{"count":1,"vulnerabilities":[{"cveID":"CVE-2024-3001"}]}"#.utf8)
        case "api.first.org":
            return Data(#"{"status":"OK","data":[{"cve":"CVE-2024-3001","epss":"0.023"}]}"#.utf8)
        case "raw.githubusercontent.com":
            let key = url.deletingPathExtension().lastPathComponent
            guard key == id || key == other else { throw IntelError.missing }
            return fixture(key, state: withdrawn.contains(key) ? "REJECTED" : "PUBLISHED")
        case "cveawg.mitre.org":
            // A stale mirror must never resurrect an explicitly rejected CVE.
            return fixture(url.lastPathComponent)
        default:
            throw URLError(.unsupportedURL)
        }
    }
}

final class DataTests: XCTestCase {
    func testRecentSummariesValidateIDsAndNeverInferRiskFromIndex() throws {
        let data = Data("""
        {"items":[
          {"id":"CVE-2024-3001","title":"  First  ","cvss":8.2,"product":"Widget",
           "publishedAt":"2024-01-02T00:00:00Z","modifiedAt":"2024-01-03T00:00:00Z",
           "kev":true,"isKev":true,"epss":0.99},
          {"id":"../bad"},{"id":"CVE-2024-12"},{},{"id":100},null,"bad row",
          {"id":"CVE-2024-3001","title":"Duplicate"},
          {"id":"CVE-2024-3002","title":null,"cvss":11,"product":42,"modifiedAt":"bad","kev":false},
          {"id":"CVE-2024-3003","cvss":"invalid","publishedAt":null,"title":[]},
          {"id":"CVE-2024-3004"},
          {"id":"CVE-2024-3005","cvss":true},{"id":"CVE-2024-3006","cvss":false},
          {"id":"CVE-2024-3007","cvss":1},{"id":"CVE-2024-3008","cvss":0}
        ]}
        """.utf8)
        let rows = try IntelParsing.recentSummaries(data)
        XCTAssertEqual(rows.map(\.id), (3001...3008).map { "CVE-2024-\($0)" })
        let first = try XCTUnwrap(rows.first)
        XCTAssertEqual(first.title, "First")
        XCTAssertEqual(first.products, ["Widget"])
        XCTAssertEqual(first.cvss, 8.2)
        XCTAssertEqual(first.severity, "HIGH")
        XCTAssertEqual(try XCTUnwrap(first.updated).timeIntervalSince(XCTUnwrap(first.published)), 86400)
        XCTAssertTrue(rows.allSatisfy { $0.kev == nil && $0.epss == nil })
        for row in rows.dropFirst().dropLast(2) { XCTAssertEqual(row, CVE(id: row.id)) }
        // JSON booleans can bridge to NSNumber. Only actual numbers are scores.
        XCTAssertEqual(rows.suffix(2).map(\.cvss), [1, 0])
        XCTAssertThrowsError(try IntelParsing.recentSummaries(Data(#"{"items":[{"id":"bad"}]}"#.utf8))) {
            XCTAssertEqual($0 as? IntelError, .invalidData)
        }
    }

    @MainActor func testLatestPreviewsSummariesThenRemovesWithdrawals() async throws {
        let server = PreviewServer()
        server.withdrawn.insert(server.other)
        let provider = IntelProvider { try await server.load($0) }
        var previews: [FeedPreview] = []
        let page = try await provider.latest(offset: 0) { preview in
            if previews.isEmpty { XCTAssertEqual(server.requests.map(\.host), ["cve.now"]) }
            previews.append(preview)
        }
        let first = try XCTUnwrap(previews.first)
        XCTAssertEqual(first.items.map(\.title), ["Unverified title", "Another title"])
        XCTAssertEqual(first.provisional, [server.id, server.other])
        XCTAssertTrue(first.items.allSatisfy { $0.kev == nil && $0.epss == nil })
        let removed = try XCTUnwrap(previews.firstIndex { !$0.provisional.contains(server.other) })
        for update in previews[removed...] {
            XCTAssertFalse(update.items.contains { $0.id == server.other })
        }
        XCTAssertEqual(previews.last?.provisional, [])
        XCTAssertEqual(previews.last?.items, page.items)
        XCTAssertEqual(page.items.map(\.id), [server.id])
        XCTAssertEqual(page.items.first?.title, "Example update")
        XCTAssertEqual(page.items.first?.kev, true)
        XCTAssertEqual(page.items.first?.epss, 0.023)
    }

    @MainActor func testEPSSAndVerifiedRecordsAreVisibleWhileCatalogIsPending() async throws {
        let server = PreviewServer()
        let (gate, release) = AsyncStream<Void>.makeStream()
        // Only the progress callback opens the gate on the successful path.
        // Bound the wait so a regression fails instead of hanging CI.
        let timeout = Task {
            try await Task.sleep(for: .seconds(3))
            release.finish()
        }
        defer { timeout.cancel(); release.finish() }
        let provider = IntelProvider { request in
            if request.url?.host == "www.cisa.gov" {
                for await _ in gate { break }
            }
            return try await server.load(request)
        }
        var sawPartial = false
        let page = try await provider.latest(offset: 0) { draft in
            if let first = draft.items.first, !draft.provisional.contains(first.id),
               first.epss == 0.023, first.kev == nil {
                sawPartial = true
                release.finish()
            }
        }
        XCTAssertTrue(sawPartial)
        XCTAssertEqual(page.items.first?.kev, true)
        XCTAssertEqual(page.items.first?.epss, 0.023)
    }

    @MainActor func testNVDCheckRequestsOneResultWithoutOtherSources() async throws {
        let server = PreviewServer()
        let provider = IntelProvider { try await server.load($0) }
        _ = try await provider.check(.nvd)
        XCTAssertEqual(server.requests.count, 1)
        let url = try XCTUnwrap(server.requests.first)
        XCTAssertEqual(url.host, "services.nvd.nist.gov")
        let query = try XCTUnwrap(URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems)
        XCTAssertTrue(query.contains(URLQueryItem(name: "resultsPerPage", value: "1")))
    }

    @MainActor func testImmediateDetailReusesPageUntilRefreshInvalidatesWithdrawnRecord() async throws {
        let server = PreviewServer()
        let provider = IntelProvider { try await server.load($0) }
        let page = try await provider.latest(offset: 0)
        XCTAssertEqual(page.items.map(\.id), [server.id, server.other])
        let initial = server.requests
        server.withdrawn.insert(server.id)
        // Inside the 90-second window both a score and a successful missing
        // score are reusable. No real clock manipulation or sleeping needed.
        for row in page.items {
            let detail = try await provider.detail(row.id)
            XCTAssertEqual(detail, row)
        }
        XCTAssertEqual(server.requests, initial)
        for refresh in [true, false] {
            do {
                _ = try await provider.detail(server.id, refresh: refresh)
                XCTFail("A withdrawal must invalidate even the earlier verified page entry")
            } catch {
                XCTAssertEqual(error as? IntelError, .withdrawn)
            }
        }
        XCTAssertFalse(server.requests.contains { $0.host == "cveawg.mitre.org" })
    }

    @MainActor func testSearchPreviewPrecedesVerificationAndIndependentRiskSignals() async throws {
        let server = PreviewServer()
        let provider = IntelProvider { try await server.load($0) }
        var previews: [FeedPreview] = []
        let page = try await provider.search("Widget", offset: 0) { preview in
            if previews.isEmpty { XCTAssertEqual(server.requests.map(\.host), ["services.nvd.nist.gov"]) }
            previews.append(preview)
        }
        let first = try XCTUnwrap(previews.first)
        XCTAssertEqual(first.provisional, [server.id])
        let nvd = try XCTUnwrap(first.items.first)
        XCTAssertEqual(nvd.title, "NVD preview")
        XCTAssertNil(nvd.kev)
        XCTAssertNil(nvd.epss)
        let final = try XCTUnwrap(page.items.first)
        XCTAssertEqual(final.title, "Example update")
        XCTAssertTrue(final.cwes.contains("CWE-89"))
        XCTAssertEqual(final.kev, true)
        XCTAssertEqual(final.epss, 0.023)
        XCTAssertEqual(page.next, 1)
        XCTAssertEqual(previews.last?.provisional, [])
        XCTAssertEqual(previews.last?.items, page.items)

        var verified: CVE?
        let detail = try await provider.detail(server.id) { verified = $0 }
        let initial = try XCTUnwrap(verified)
        XCTAssertNil(initial.kev)
        XCTAssertNil(initial.epss)
        XCTAssertEqual(initial.title, final.title)
        XCTAssertEqual(initial.cwes, final.cwes)
        XCTAssertEqual(detail, final)
    }

    func testRecentAndDirectorySurviveRawHostTimeout() async throws {
        let provider = IntelProvider { request in
            switch request.url?.host {
            case "cve.now":
                return Data(#"{"items":[{"id":"CVE-2024-3001"},{"id":"../bad"},{"id":"CVE-2024-3001"}]}"#.utf8)
            case "cveawg.mitre.org": return fixture("CVE-2024-3001")
            case "cdn.jsdelivr.net":
                return Data(#"[{"shortName":"Example","organizationName":"Example Inc"}]"#.utf8)
            default: throw URLError(.timedOut)
            }
        }
        let page = try await provider.latest(offset: 0)
        XCTAssertEqual(page.items.map(\.id), ["CVE-2024-3001"])
        XCTAssertEqual(page.items.first?.cna, "Example")
        let directory = try await provider.directory()
        XCTAssertEqual(directory.first?.shortName, "Example")
    }

    func testV5NormalizationAndOfflineRoundTrip() throws {
        let id = "CVE-2024-9999"
        let row = try IntelParsing.record(fixture(id), expected: id)
        XCTAssertEqual(row.cna, "Example")
        XCTAssertEqual(row.cvss, 9.3)
        XCTAssertEqual(row.severity, "CRITICAL")
        XCTAssertEqual(row.vector, "CVSS:4.0")
        XCTAssertEqual(row.summary, "说明")
        XCTAssertEqual(row.products, ["Example · Widget"])
        XCTAssertEqual(row.cpes, ["cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*"])
        XCTAssertEqual(row.solutions, ["Update to version 2."])
        XCTAssertEqual(row.ratings, ["CVSS:4.0 / 9.3 / CVSS:4.0", "CVSS:3.1 / 7.4", "CVSS:4.0 / 10.0"])
        XCTAssertEqual(row.cwes, ["CWE-20", "CWE-79"])
        XCTAssertEqual(row.references.map(\.absoluteString), ["https://example.org/notice", "https://example.com/"])
        XCTAssertEqual(try XCTUnwrap(row.updated).timeIntervalSince(XCTUnwrap(row.published)), 0.123, accuracy: 0.001)
        XCTAssertEqual(try JSONDecoder().decode(CVE.self, from: JSONEncoder().encode(row)), row)
        XCTAssertThrowsError(try IntelParsing.record(fixture(id), expected: "CVE-2024-1000"))
        XCTAssertThrowsError(try IntelParsing.record(fixture(id, state: "REJECTED"), expected: id)) {
            XCTAssertEqual($0 as? IntelError, .withdrawn)
        }
    }

    func testOnlyUniqueNewIDsFromCompleteBatches() throws {
        let partial = #"""
        [
          {"new":[{"cveId":"CVE-2024-0001","note":"escaped \"}"}],"updated":[{"cveId":"CVE-2024-1111"}]},
          {"new":[{"cveId":"CVE-2024-0001"},{"cveId":"CVE-2024-10000"},{"cveId":"../bad"}]},
          {"new":[{"cveId":"CVE-2024-2020"},
        """#
        XCTAssertEqual(try IntelParsing.newIDs(Data(partial.utf8)), ["CVE-2024-0001", "CVE-2024-10000"])
        XCTAssertThrowsError(try IntelParsing.newIDs(Data("<html>".utf8)))
    }

    func testPaginationAndRiskBatching() async throws {
        let server = FeedServer()
        let provider = IntelProvider { try await server.load($0) }
        let first = try await provider.latest(offset: 0)
        XCTAssertEqual(first.items.count, 12)
        XCTAssertEqual(first.items.first?.kev, true)
        XCTAssertEqual(first.items.first?.epss, 0.013)
        XCTAssertEqual(first.items.last?.kev, false)
        XCTAssertNil(first.items.last?.epss)
        let second = try await provider.latest(offset: XCTUnwrap(first.next))
        XCTAssertEqual(second.items.map(\.id), ["CVE-2024-1012"])
        XCTAssertNil(second.next)
        let paths = await server.paths
        let queries = await server.riskQueries
        let range = await server.range
        XCTAssertEqual(range, "bytes=0-524287")
        XCTAssertEqual(paths.filter { $0.hasSuffix("deltaLog.json") }.count, 1)
        XCTAssertEqual(paths.filter { $0.hasSuffix("vulnerabilities.json") }.count, 1)
        XCTAssertEqual(queries.count, 2)
        XCTAssertEqual(queries.first?.split(separator: ",").count, 12)
    }

    func testExactSearchDoesNotAssumeUnavailableRiskIsZero() async throws {
        let provider = IntelProvider { request in
            guard request.url?.path.hasSuffix("/2024/0xxx/CVE-2024-0042.json") == true else {
                throw URLError(.timedOut)
            }
            return fixture("CVE-2024-0042")
        }
        let page = try await provider.search(" cve-2024-0042\n", offset: 0)
        let item = try XCTUnwrap(page.items.first)
        XCTAssertNil(item.kev)
        XCTAssertNil(item.epss)
        XCTAssertNil(page.next)
        do {
            _ = try await provider.detail("CVE-2024-0042/..")
            XCTFail("Invalid identifier")
        } catch { XCTAssertEqual(error as? IntelError, .invalidID) }
    }

    func testDirectoryUsesGitHubContentsWhenBothFileHostsFail() async throws {
        let provider = IntelProvider { request in
            switch request.url?.host {
            case "cdn.jsdelivr.net": throw URLError(.networkConnectionLost)
            case "raw.githubusercontent.com": return Data("[]".utf8)
            case "api.github.com":
                XCTAssertEqual(request.url?.path, "/repos/CVEProject/cve-website/contents/src/assets/data/CNAsList.json")
                XCTAssertEqual(request.value(forHTTPHeaderField: "Accept"), "application/vnd.github.raw+json")
                XCTAssertNil(request.value(forHTTPHeaderField: "Range"))
                return Data(#"[{"shortName":"Example","organizationName":"Example Inc"}]"#.utf8)
            default: throw URLError(.unsupportedURL)
            }
        }
        let entries = try await provider.directory()
        XCTAssertEqual(entries, [CNA(shortName: "Example", name: "Example Inc")])
    }

    func testDirectoryAndIncompleteSignals() throws {
        let data = Data("""
        [{"shortName":"Snow","organizationName":"Snow Software"},
         {"shortName":"Snow","organizationName":"Duplicate"},
         {"shortName":"SNOW","organizationName":"Snowflake"},
         {"shortName":"@b","organizationName":"Beta"}]
        """.utf8)
        let names = try IntelParsing.directory(data).map(\.id)
        XCTAssertEqual(Set(names), ["Snow", "SNOW", "@b"])
        XCTAssertEqual(names.count, 3)
        XCTAssertThrowsError(try IntelParsing.directory(Data("[]".utf8)))
        XCTAssertThrowsError(try IntelParsing.kev(Data(#"{"count":1,"vulnerabilities":[]}"#.utf8)))
        let epss = Data(#"{"status":"OK","data":[{"cve":"A","epss":"0"},{"cve":"B","epss":"4"}]}"#.utf8)
        XCTAssertEqual(try IntelParsing.epss(epss), ["A": 0])
    }

    func testKeywordSearchRetainsNVDDataWhenV5Offline() async throws {
        let provider = IntelProvider { request in
            guard request.url?.host == "services.nvd.nist.gov" else { throw URLError(.timedOut) }
            XCTAssertTrue(request.url?.query?.contains("keywordSearch=C%2B%2B%20%26%20XML") == true)
            return Data("""
            {"startIndex":0,"totalResults":2,"vulnerabilities":[{"cve":{
              "id":"CVE-2024-23456","descriptions":[{"lang":"en","value":"Example"}],
              "published":"2024-03-01T02:15:00.000","sourceIdentifier":"issuer@example.org",
              "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":8.2}}],"ssvcV203":[{"ssvcData":{}}]},
              "weaknesses":[{"description":[{"lang":"en","value":"CWE-20"}]}]
            }}]}
            """.utf8)
        }
        let page = try await provider.search("C++ & XML", offset: 0)
        XCTAssertEqual(page.next, 1)
        let row = try XCTUnwrap(page.items.first)
        XCTAssertEqual(row.cna, "")
        XCTAssertEqual(row.cwes, ["CWE-20"])
        XCTAssertNotNil(row.published)
        XCTAssertEqual(row.severity, "HIGH")
    }

    func testExactCWEUsesDedicatedFilterAndMergesMissingProduct() async throws {
        let provider = IntelProvider { request in
            let url = try XCTUnwrap(request.url)
            if url.host == "services.nvd.nist.gov" {
                let query = try XCTUnwrap(URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems)
                XCTAssertTrue(query.contains(URLQueryItem(name: "cweId", value: "CWE-79")))
                XCTAssertFalse(query.contains { $0.name == "keywordSearch" })
                return Data("""
                {"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{
                  "id":"CVE-2024-12345","descriptions":[{"lang":"en","value":"Example"}],
                  "affected":[{"affectedData":[{"vendor":" Example ","product":" Widget "},{"vendor":"   "}]}]
                }}]}
                """.utf8)
            }
            guard url.path.hasSuffix("/CVE-2024-12345.json") else { throw URLError(.timedOut) }
            return Data("""
            {"cveMetadata":{"cveId":"CVE-2024-12345","state":"PUBLISHED","assignerShortName":"Example"},
             "containers":{"cna":{"affected":[{"vendor":"n/a","product":"unknown"}]}}}
            """.utf8)
        }
        let page = try await provider.search("  cWe-79\n", offset: 0)
        XCTAssertEqual(page.items.first?.cna, "Example")
        XCTAssertEqual(page.items.first?.products, ["Example · Widget"])
        let detail = try await provider.detail("CVE-2024-12345")
        XCTAssertEqual(detail.products, ["Example · Widget"])
    }

    func testKEVMirrorReplacesInvalidCatalog() async throws {
        let provider = IntelProvider { request in
            let url = try XCTUnwrap(request.url)
            if url.host == "www.cisa.gov" {
                return Data(#"{"count":1,"vulnerabilities":[{"cveID":"invalid"}]}"#.utf8)
            }
            if url.absoluteString == "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json" {
                return Data(#"{"count":1,"vulnerabilities":[{"cveID":"CVE-2024-3001"}]}"#.utf8)
            }
            guard url.path.hasSuffix("/CVE-2024-3001.json") else { throw URLError(.timedOut) }
            return fixture("CVE-2024-3001")
        }
        let item = try await provider.detail("CVE-2024-3001")
        XCTAssertEqual(item.kev, true)
    }

    func testNVDExtrasSurviveDetailWithoutAnotherKeywordQuery() async throws {
        let provider = IntelProvider { request in
            if request.url?.host == "services.nvd.nist.gov" {
                return Data("""
                {"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{
                  "id":"CVE-2024-12345","descriptions":[{"lang":"en","value":"Example"}],
                  "metrics":{"cvssMetricV2":[{"cvssData":{"baseScore":7.0}}]},
                  "affected":[{"affectedData":[{"vendor":"Example","product":"Widget"}]}],
                  "configurations":[{"nodes":[{"cpeMatch":[
                    {"criteria":"cpe:/a:example:widget:1.0","vulnerable":true},
                    {"criteria":"cpe:/o:example:os","vulnerable":false}
                  ]}]}]
                }}]}
                """.utf8)
            }
            guard request.url?.host == "raw.githubusercontent.com" else { throw URLError(.timedOut) }
            return fixture("CVE-2024-12345")
        }
        let page = try await provider.search("Widget", offset: 0)
        let first = try XCTUnwrap(page.items.first)
        let detail = try await provider.detail(first.id)
        XCTAssertEqual(first, detail)
        XCTAssertEqual(detail.cvss, 9.3)
        XCTAssertEqual(detail.ratings.last, "CVSS:2.0 / 7.0")
        XCTAssertEqual(detail.products, ["Example · Widget"])
        XCTAssertEqual(detail.cpes, ["cpe:/a:example:widget:1.0", "cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*"])
    }

    func testSourceSwitchAndNoFallbackOnWithdrawal() async throws {
        let provider = IntelProvider { request in
            switch request.url?.host {
            case "cveawg.mitre.org":
                return Data(#"{"cveMetadata":{"state":"REJECTED","cveId":"CVE-2024-3001"}}"#.utf8)
            case "raw.githubusercontent.com": return fixture("CVE-2024-3001")
            default: throw URLError(.timedOut)
            }
        }
        let original = try await provider.detail("CVE-2024-3001")
        XCTAssertEqual(original.cna, "Example")
        await provider.preferCVEServices(true)
        do {
            _ = try await provider.detail("CVE-2024-3001")
            XCTFail("Withdrawn records must not fall through to stale mirrors")
        } catch { XCTAssertEqual(error as? IntelError, .withdrawn) }
    }
}
