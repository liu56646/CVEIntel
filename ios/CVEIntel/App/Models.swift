import Foundation
import SwiftData

// A single JSON snapshot can be retained by both a favorite and an opened alert.
@Model final class StoredCVE {
    @Attribute(.unique) var cveId: String
    var snapshot: Data
    var savedAt: Date
    var favoriteAt: Date?
    var fromNotification: Bool
    var withdrawn: Bool = false
    var tags: String
    var note: String

    init(id: String, snapshot: Data) {
        cveId = id
        self.snapshot = snapshot
        savedAt = Date()
        fromNotification = false
        tags = ""
        note = ""
    }

    var value: CVE? { try? JSONDecoder().decode(CVE.self, from: snapshot) }
}

@Model final class FollowedCNA {
    @Attribute(.unique) var key: String
    var shortName: String
    var name: String
    var followedAt: Date
    var minimumScore: Int = 0
    var kevOnly: Bool = false
    var muted: Bool = false

    init(_ shortName: String, name: String) {
        self.shortName = shortName
        // The official directory contains distinct "Snow" and "SNOW" publishers.
        key = shortName
        self.name = name
        followedAt = Date()
    }
}

@Model final class ReadCVE {
    @Attribute(.unique) var cveId: String
    var date: Date

    init(_ id: String) {
        cveId = id
        date = Date()
    }
}

@Model final class NotificationRecord {
    @Attribute(.unique) var cveId: String
    var cna: String
    var summary: String
    var severity: String
    var receivedAt: Date
    var isRead: Bool

    init(_ notice: PushNotice) {
        cveId = notice.id
        cna = notice.cna
        summary = notice.summary
        severity = notice.severity
        receivedAt = notice.date
        isRead = false
    }
}

@Model final class AppSettings {
    @Attribute(.unique) var key: String
    var notificationsEnabled: Bool
    var workerOrigin: String
    var needsSync: Bool
    var lastSync: Date?
    var minimumScore: Int = 0
    var kevOnly: Bool = false
    var quietEnabled: Bool = false
    var quietStart: Int = 1320
    var quietEnd: Int = 480
    var quietTimeZone: String = "Asia/Shanghai"
    var preferCVEServices: Bool = false

    init() {
        key = "local"
        notificationsEnabled = false
        workerOrigin = ""
        needsSync = false
    }
}
