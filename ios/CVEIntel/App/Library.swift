import Foundation
import Observation
import SwiftData

// The home and CNA tabs must page through the same in-memory delta snapshot.
@Observable final class FeedSession {
    var pages = FeedPages()
    var loading = false
    var error: String?
    var failedOffset = 0
    var refreshed: Date?
}

@MainActor @Observable final class Library {
    let provider: any IntelProviding
    let latest = FeedSession()
    let settings: AppSettings
    // Releasing the container resets its main context and invalidates the live models.
    private let container: ModelContainer
    @ObservationIgnored private let context: ModelContext
    @ObservationIgnored var subscriptionChanged: (() -> Void)?
    private(set) var stored: [String: StoredCVE] = [:]
    private(set) var follows: [String: FollowedCNA] = [:]
    private(set) var read: Set<String> = []
    private(set) var history: [String: NotificationRecord] = [:]
    var failure: String?
    var pushed: PushNotice?

    static func makeContainer(inMemory: Bool = false) throws -> ModelContainer {
        let schema = Schema([StoredCVE.self, ReadCVE.self, FollowedCNA.self, NotificationRecord.self, AppSettings.self])
        return try ModelContainer(for: schema, configurations: [
            ModelConfiguration(schema: schema, isStoredInMemoryOnly: inMemory, cloudKitDatabase: .none)
        ])
    }

    init(container: ModelContainer, provider: any IntelProviding = IntelProvider()) throws {
        self.container = container
        self.provider = provider
        let context = container.mainContext
        context.autosaveEnabled = false
        self.context = context
        if let saved = try context.fetch(FetchDescriptor<AppSettings>()).first {
            settings = saved
        } else {
            let config = AppSettings()
            context.insert(config)
            try context.save()
            settings = config
        }

        for item in try context.fetch(FetchDescriptor<StoredCVE>()) { stored[item.cveId] = item }
        for cna in try context.fetch(FetchDescriptor<FollowedCNA>()) { follows[cna.key] = cna }
        for item in try context.fetch(FetchDescriptor<NotificationRecord>()) { history[item.cveId] = item }
        read = Set(try context.fetch(FetchDescriptor<ReadCVE>()).map(\.cveId))
    }

    @discardableResult
    func save() -> Bool {
        do {
            try context.save()
            return true
        } catch {
            context.rollback()
            failure = "保存失败，变更已撤销。\(error.localizedDescription)"
            return false
        }
    }

    func isFavorite(_ id: String) -> Bool { stored[id]?.favoriteAt != nil }

    func toggleFavorite(_ item: CVE) {
        if let existing = stored[item.id], existing.favoriteAt != nil {
            if existing.fromNotification {
                existing.favoriteAt = nil
                existing.note = ""
                existing.tags = ""
                save()
            } else {
                context.delete(existing)
                if save() { stored.removeValue(forKey: item.id) }
            }
        } else if let existing = stored[item.id] {
            existing.favoriteAt = Date()
            save()
        } else {
            cache(item, favorite: true)
        }
    }

    func annotate(id: String, tags: String, note: String) {
        guard let record = stored[id], record.favoriteAt != nil else { return }
        record.tags = tags.trimmingCharacters(in: .whitespacesAndNewlines)
        record.note = note.trimmingCharacters(in: .whitespacesAndNewlines)
        save()
    }

    func cache(_ item: CVE, favorite: Bool = false, fromNotification: Bool = false) {
        guard favorite || fromNotification || stored[item.id] != nil else { return }
        do {
            let data = try JSONEncoder().encode(item)
            let record = stored[item.id] ?? StoredCVE(id: item.id, snapshot: data)
            if stored[item.id] == nil { context.insert(record) }
            record.snapshot = data
            record.savedAt = Date()
            record.withdrawn = false
            if favorite { record.favoriteAt = Date() }
            if fromNotification { record.fromNotification = true }
            if save() { stored[item.id] = record }
        } catch {
            failure = "无法缓存 \(item.id)。\(error.localizedDescription)"
        }
    }

    func retainNotificationDetail(_ id: String) {
        guard let entry = stored[id], !entry.fromNotification else { return }
        entry.fromNotification = true
        save()
    }

    func markWithdrawn(_ id: String) {
        guard let entry = stored[id] else { return }
        entry.withdrawn = true
        save()
    }

    func clearNotificationCache() {
        var removed: [String] = []
        for (id, entry) in stored where entry.fromNotification {
            if entry.favoriteAt == nil {
                removed.append(id)
                context.delete(entry)
            } else {
                entry.fromNotification = false
            }
        }
        if save() { for id in removed { stored.removeValue(forKey: id) } }
    }

    func markRead(_ id: String) {
        let isNew = !read.contains(id)
        guard isNew || history[id]?.isRead == false else { return }
        if isNew { context.insert(ReadCVE(id)) }
        history[id]?.isRead = true
        if save() { read.insert(id) }
    }

    func receive(_ notice: PushNotice, opened: Bool) {
        if history[notice.id] == nil {
            let record = NotificationRecord(notice)
            context.insert(record)
            if save() { history[notice.id] = record }
        }
        if opened {
            markRead(notice.id)
            pushed = notice
        }
    }

    func toggleFollow(_ shortName: String, name: String = "") {
        let short = shortName.trimmingCharacters(in: .whitespacesAndNewlines)
        let key = short
        guard !key.isEmpty else { return }
        let previous = follows[key]
        var newCNA: FollowedCNA?
        if let previous {
            context.delete(previous)
        } else {
            let cna = FollowedCNA(short, name: name)
            context.insert(cna)
            newCNA = cna
        }
        if settings.notificationsEnabled { settings.needsSync = true }
        if save() {
            follows[key] = newCNA
            if settings.notificationsEnabled { subscriptionChanged?() }
        }
    }

    func setNotifications(_ enabled: Bool) {
        settings.notificationsEnabled = enabled
        settings.needsSync = !settings.workerOrigin.isEmpty
        if save() { subscriptionChanged?() }
    }

    func saveRules() {
        if settings.notificationsEnabled { settings.needsSync = true }
        if save(), settings.notificationsEnabled { subscriptionChanged?() }
    }

    func subscription(token: String?) -> Subscription {
        let quiet = Subscription.Quiet(start: settings.quietStart, end: settings.quietEnd,
                                       timeZone: settings.quietTimeZone)
        let rules = follows.values.map {
            Subscription.Rule(cna: $0.shortName, minimumScore: $0.minimumScore, kevOnly: $0.kevOnly, muted: $0.muted)
        }
        return Subscription(enabled: settings.notificationsEnabled, deviceToken: token,
                            cnas: follows.values.map(\.shortName), minimumScore: settings.minimumScore,
                            kevOnly: settings.kevOnly, quiet: settings.quietEnabled ? quiet : nil, rules: rules)
    }
}
