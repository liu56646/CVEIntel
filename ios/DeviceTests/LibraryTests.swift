import XCTest
import SwiftData
@testable import CVEIntel

final class LibraryTests: XCTestCase {
    @MainActor func testStartupRetainsContainerAndSettings() async throws {
        let library = try Library(container: Library.makeContainer(inMemory: true))
        await Task.yield()
        XCTAssertFalse(library.settings.preferCVEServices)
        library.toggleFollow("Example")
        XCTAssertNotNil(library.follows["Example"])
    }

    @MainActor func testOfflineSnapshotAcrossContextsAndRemoval() async throws {
        let container = try Library.makeContainer(inMemory: true)
        let library = try Library(container: container)
        let item = CVE(id: "CVE-2024-1010", summary: "Local copy", cna: "Example", cvss: 7.5)
        library.cache(item)
        XCTAssertTrue(library.stored.isEmpty)
        library.toggleFavorite(item)
        library.annotate(id: item.id, tags: "sample", note: "reviewed")
        library.markRead(item.id)
        let context = ModelContext(container)
        let snapshot = try XCTUnwrap(context.fetch(FetchDescriptor<StoredCVE>()).first)
        XCTAssertEqual(snapshot.value, item)
        XCTAssertEqual(snapshot.tags, "sample")
        XCTAssertEqual(snapshot.note, "reviewed")
        XCTAssertEqual(try context.fetchCount(FetchDescriptor<ReadCVE>()), 1)
        let originalTime = snapshot.savedAt
        library.retainNotificationDetail(item.id)
        library.markWithdrawn(item.id)
        XCTAssertEqual(library.stored[item.id]?.savedAt, originalTime)
        XCTAssertEqual(library.stored[item.id]?.withdrawn, true)
        library.clearNotificationCache()
        library.toggleFavorite(item)
        XCTAssertEqual(try ModelContext(container).fetchCount(FetchDescriptor<StoredCVE>()), 0)
    }

    @MainActor func testHistoryDedupAndCacheOwnership() async throws {
        let container = try Library.makeContainer(inMemory: true)
        let library = try Library(container: container)
        let item = CVE(id: "CVE-2024-1010", cna: "Example")
        let notice = try XCTUnwrap(PushNotice([
            "cveId": item.id, "cna": item.cna, "severity": "HIGH",
            "summary": "Alert", "route": "cveintel://cve/" + item.id
        ], date: Date()))
        library.receive(notice, opened: false)
        XCTAssertNil(library.pushed)
        XCTAssertTrue(library.stored.isEmpty)
        library.receive(notice, opened: true)
        library.receive(notice, opened: false)
        XCTAssertEqual(library.history.count, 1)
        XCTAssertEqual(library.history[item.id]?.isRead, true)
        XCTAssertEqual(library.pushed, notice)
        library.cache(item, fromNotification: true)
        library.toggleFavorite(item)
        library.clearNotificationCache()
        XCTAssertEqual(library.stored[item.id]?.value, item)
        library.cache(item, fromNotification: true)
        library.toggleFavorite(item)
        XCTAssertFalse(library.isFavorite(item.id))
        XCTAssertEqual(library.stored[item.id]?.value, item)
        library.clearNotificationCache()
        XCTAssertTrue(library.stored.isEmpty)
        XCTAssertEqual(library.history.count, 1)
    }

    @MainActor func testChangesOnlySyncWithPermissionAndSurviveReopening() async throws {
        let container = try Library.makeContainer(inMemory: true)
        let library = try Library(container: container)
        var changes = 0
        library.subscriptionChanged = { changes += 1 }
        library.toggleFollow("Snow")
        XCTAssertEqual(changes, 0)
        library.settings.workerOrigin = "https://example.org"
        library.setNotifications(true)
        library.toggleFollow("SNOW")
        library.follows["Snow"]?.muted = true
        library.saveRules()
        XCTAssertEqual(changes, 3)
        let reopened = try Library(container: container)
        XCTAssertTrue(reopened.settings.needsSync)
        XCTAssertEqual(reopened.subscription(token: "abcd").cnas, ["SNOW", "Snow"])
        XCTAssertEqual(reopened.subscription(token: "abcd").rules.first?.muted, true)
        reopened.toggleFollow("SNOW")
        XCTAssertEqual(reopened.follows.count, 1)
        reopened.setNotifications(false)
        XCTAssertTrue(reopened.subscription(token: "abcd").cnas.isEmpty)
    }
}
