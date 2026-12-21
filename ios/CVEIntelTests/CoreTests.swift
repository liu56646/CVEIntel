import Foundation
import XCTest
@testable import CVEIntel

final class CoreTests: XCTestCase {
    private let sample = CVE(id: "CVE-2024-1001", title: "Maintenance release", cna: "Snow",
                             published: Date(timeIntervalSince1970: 1), cvss: 9.5, kev: true, epss: 0.0,
                             cwes: ["CWE-20"], products: ["Example · Package"])
    private let other = CVE(id: "CVE-2024-1002", cna: "SNOW", published: Date(timeIntervalSince1970: 2))
    private let key = String(repeating: "z", count: 48)

    func testFilterDoesNotConflateCNAsOrUnknownKEV() {
        let list = [other, sample]
        var filter = FeedFilter(following: true)
        XCTAssertEqual(filter.apply(to: list, follows: ["Snow"], read: []), [sample])
        filter.following = false
        filter.kevOnly = true
        XCTAssertEqual(filter.apply(to: list, follows: [], read: []), [sample])
        filter.severity = .critical
        filter.unread = true
        filter.term = "cwe-20"
        XCTAssertEqual(filter.apply(to: list, follows: [], read: []), [sample])
        XCTAssertTrue(filter.apply(to: list, follows: [], read: [sample.id]).isEmpty)
        XCTAssertTrue(sample.matches("packAGE"))
        XCTAssertFalse(sample.matches("CWE-79"))
    }

    @MainActor func testPreviewDoesNotReplaceVerifiedItemsOrAdvancePagination() async {
        let state = FeedSession()
        let summary = CVE(id: sample.id, title: "Temporary title")
        let early = FeedPreview(items: [summary, other], provisional: [summary.id, other.id])
        state.show(early, at: 0)
        XCTAssertEqual(state.preview?.items, [summary, other])
        XCTAssertTrue(state.pages.items.isEmpty)
        state.finish()
        XCTAssertTrue(state.provisional.isEmpty)
        XCTAssertNil(state.preview)

        state.pages.accept(CVEPage(items: [sample], next: 1), at: 0)
        state.show(early, at: 0)
        XCTAssertNil(state.preview, "Pull-to-refresh should keep the old page visible")
        state.show(early, at: 1)
        XCTAssertEqual(state.preview?.items, [sample, other])
        XCTAssertEqual(state.provisional, [other.id])
        state.finish()
        XCTAssertEqual(state.pages.items, [sample])
        XCTAssertEqual(state.pages.next, 1)
    }

    @MainActor func testFailedVerificationDiscardsSummaryAndRetainsPreviousPage() async {
        let state = FeedSession()
        let provider = IntelProvider { request in
            if request.url?.host == "cve.now" {
                return Data(#"{"items":[{"id":"CVE-2024-1010","title":"Not verified"}]}"#.utf8)
            }
            throw URLError(.notConnectedToInternet)
        }
        await state.load(provider, query: nil, at: 0)
        XCTAssertNotNil(state.error)
        XCTAssertFalse(state.loading)
        XCTAssertTrue(state.pages.items.isEmpty)
        XCTAssertNil(state.preview)
        XCTAssertNil(state.refreshed)
        state.pages.accept(CVEPage(items: [sample], next: 1), at: 0)
        await state.load(provider, query: nil, at: 0)
        XCTAssertEqual(state.pages.items, [sample])
        XCTAssertEqual(state.pages.next, 1)
        XCTAssertEqual(state.failedOffset, 0)
    }

    func testPaginationUpdatesDuplicateAndRefreshReplacesAll() {
        var feed = FeedPages()
        feed.accept(CVEPage(items: [sample, sample], next: 2), at: 0)
        XCTAssertEqual(feed.items, [sample])
        var replacement = sample
        replacement.title = "Revised"
        feed.accept(CVEPage(items: [other, replacement], next: 2), at: 2)
        XCTAssertNil(feed.next)
        XCTAssertEqual(feed.items, [replacement, other])
        XCTAssertEqual(FeedFilter().apply(to: feed.items, follows: [], read: []), [other, replacement])
        let sorted = FeedFilter(order: .epss).apply(to: feed.items, follows: [], read: [])
        XCTAssertEqual(sorted, [replacement, other], "A real zero must precede an unknown score")
        feed.accept(CVEPage(items: [other], next: nil), at: 0)
        XCTAssertEqual(feed.items, [other])
    }

    func testSubscriptionRequestHasExpectedContract() throws {
        let quiet = Subscription.Quiet(start: 1320, end: 480, timeZone: "Asia/Shanghai")
        let body = Subscription(enabled: true, deviceToken: "abcd", cnas: ["Snow", "SNOW", "Snow"],
                                minimumScore: 4, kevOnly: false, quiet: quiet,
                                rules: [.init(cna: "Snow", minimumScore: 7, kevOnly: true, muted: false)])
        let request = try body.request(origin: " HTTPS://Example.ORG/ ", secret: key)
        XCTAssertEqual(request.url?.absoluteString, "https://example.org/v1/subscription")
        XCTAssertEqual(request.httpMethod, "PUT")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer " + key)
        let data = try XCTUnwrap(request.httpBody)
        XCTAssertEqual(try JSONDecoder().decode(Subscription.self, from: data), body)
        XCTAssertEqual(body.cnas, ["SNOW", "Snow"])
        XCTAssertFalse(String(decoding: data, as: UTF8.self).contains(key))
        XCTAssertEqual(body.rules.first?.minimumScore, 7)
    }

    func testDisablingDropsDeviceDetailsAndNoTokenIsNeeded() throws {
        let off = Subscription(enabled: false, deviceToken: "abcd", cnas: ["Snow"], minimumScore: 7, kevOnly: true,
                               quiet: .init(start: 60, end: 80, timeZone: "UTC"),
                               rules: [.init(cna: "Snow", minimumScore: 7, kevOnly: true, muted: true)])
        XCTAssertEqual(off, Subscription(enabled: false, deviceToken: nil, cnas: []))
        XCTAssertNoThrow(try off.request(origin: "https://example.org", secret: key))
        let on = Subscription(enabled: true, deviceToken: nil, cnas: ["Snow"])
        XCTAssertThrowsError(try on.request(origin: "https://example.org", secret: key))
    }

    func testServiceRejectsUnsafeAddressesAndInvalidSecret() {
        for bad in ["http://example.org", "https://user@example.org", "https://example.org/path",
                    "https://example.org/?q=1", "https://example.org#test", "https://example.org:8080", "https://"] {
            XCTAssertThrowsError(try Subscription.origin(bad), bad)
        }
        for secret in ["test", key + "\n", key + " bad"] {
            XCTAssertThrowsError(try Subscription.validate(secret: secret))
        }
    }

    func testRemoteAlertMatchesValidatedInternalRouteOnly() {
        let now = Date()
        var payload = ["cveId": sample.id, "cna": "Snow", "severity": "critical",
                       "summary": "Published", "route": "cveintel://cve/" + sample.id]
        XCTAssertEqual(PushNotice(payload, date: now)?.id, sample.id)
        XCTAssertEqual(PushNotice(payload, date: now)?.severity, "CRITICAL")
        payload["route"] = "https://example.org"
        XCTAssertNil(PushNotice(payload, date: now))
        payload["route"] = "cveintel://cve/" + other.id
        XCTAssertNil(PushNotice(payload, date: now))
        payload["cveId"] = "../test"
        payload["route"] = "cveintel://cve/../test"
        XCTAssertNil(PushNotice(payload, date: now))
    }

    func testRefreshPreservesSupplementaryValuesOnlyForSameRevision() {
        var saved = sample
        saved.ratings = ["CVSS:3.1 / 9.5"]
        saved.cpes = ["cpe:example"]
        var fresh = CVE(id: sample.id, cna: sample.cna)
        fresh.preserveSupplement(from: saved)
        XCTAssertEqual(fresh.ratings, saved.ratings)
        XCTAssertEqual(fresh.cpes, saved.cpes)
        XCTAssertEqual(fresh.cvss, sample.cvss)
        XCTAssertNil(fresh.kev, "Stale KEV data must not be presented as current")
        var revised = CVE(id: sample.id, cna: sample.cna, updated: Date())
        revised.preserveSupplement(from: saved)
        XCTAssertTrue(revised.ratings.isEmpty)
        XCTAssertTrue(revised.cpes.isEmpty)
    }
}
