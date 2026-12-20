import SwiftUI
import UserNotifications
import Security

private enum SyncKey {
    static func query(_ origin: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: (Bundle.main.bundleIdentifier ?? "CVEIntel") + ".sync",
            kSecAttrAccount as String: origin
        ]
    }

    static func read(_ origin: String) throws -> String {
        var query = query(origin)
        query[kSecReturnData as String] = true
        var found: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &found) == errSecSuccess,
              let data = found as? Data, let key = String(data: data, encoding: .utf8) else {
            throw SubscriptionError.invalidSecret
        }
        return key
    }

    static func write(_ secret: String, origin: String) throws {
        let query = query(origin)
        let value: [String: Any] = [
            kSecValueData as String: Data(secret.utf8),
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        let result = SecItemUpdate(query as CFDictionary, value as CFDictionary)
        if result == errSecItemNotFound {
            let inserted = SecItemAdd(query.merging(value) { _, new in new } as CFDictionary, nil)
            guard inserted == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(inserted)) }
        } else if result != errSecSuccess {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(result))
        }
    }
}

private final class NoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

@MainActor
final class PushController: NSObject, UIApplicationDelegate, ObservableObject, UNUserNotificationCenterDelegate {
    @Published private(set) var status = "未开启"
    @Published private(set) var denied = false
    @Published private(set) var syncing = false
    private var deviceToken: String?
    private var library: Library?
    private var pending: [(PushNotice, Bool)] = []
    private var revision = 0
    private var registering = false
    private let session = URLSession(configuration: .ephemeral, delegate: NoRedirect(), delegateQueue: nil)

    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        registering = false
        self.deviceToken = deviceToken.map { String(format: "%02x", $0) }.joined()
        enqueueSync()
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        registering = false
        status = "APNs 注册失败。\(error.localizedDescription)"
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter,
                                             willPresent notification: UNNotification,
                                             withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        guard let event = PushNotice(notification.request.content.userInfo, date: notification.date) else {
            completionHandler([])
            return
        }
        Task { @MainActor in
            self.process(event, opened: false)
            completionHandler(self.library?.settings.notificationsEnabled == false ? [] : [.banner, .list, .sound])
        }
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                             withCompletionHandler completionHandler: @escaping () -> Void) {
        let notification = response.notification
        if response.actionIdentifier == UNNotificationDefaultActionIdentifier,
           let event = PushNotice(notification.request.content.userInfo, date: notification.date) {
            Task { @MainActor in
                self.process(event, opened: true)
                completionHandler()
            }
        } else {
            completionHandler()
        }
    }

    private func process(_ event: PushNotice, opened: Bool) {
        if let library { library.receive(event, opened: opened) }
        else { pending.append((event, opened)) }
    }

    func bind(_ library: Library) {
        self.library = library
        library.subscriptionChanged = { [weak self] in self?.enqueueSync() }
        for (event, opened) in pending { process(event, opened: opened) }
        pending.removeAll()
        status = library.settings.needsSync ? "等待同步" : "未开启"
    }

    func becameActive() async {
        let center = UNUserNotificationCenter.current()
        for item in await center.deliveredNotifications() {
            if let event = PushNotice(item.request.content.userInfo, date: item.date) {
                process(event, opened: false)
            }
        }
        guard let library else { return }
        let authorization = await center.notificationSettings().authorizationStatus
        denied = authorization == .denied
        if library.settings.notificationsEnabled {
            if denied {
                library.setNotifications(false)
            } else if deviceToken == nil || library.settings.needsSync {
                enqueueSync()
            }
        } else if library.settings.needsSync {
            enqueueSync()
        }
    }

    func enable() async {
        do {
            let granted = try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])
            denied = !granted
            if granted { library?.setNotifications(true) }
            else { status = "请在系统设置中允许通知" }
        } catch {
            status = "无法请求通知权限。\(error.localizedDescription)"
        }
    }

    func configure(address: String, secret: String) throws {
        guard let library else { return }
        let base = try Subscription.origin(address)
        let settings = library.settings
        let previous = settings.workerOrigin
        if previous != base && !previous.isEmpty && (settings.notificationsEnabled || settings.needsSync) {
            throw ConfigError.previousActive
        }
        let key = secret.trimmingCharacters(in: .whitespacesAndNewlines)
        try Subscription.validate(secret: key)
        try SyncKey.write(key, origin: base)
        settings.workerOrigin = base
        if previous != base { settings.lastSync = nil }
        if settings.notificationsEnabled { settings.needsSync = true }
        if library.save() {
            if previous != base && !previous.isEmpty {
                SecItemDelete(SyncKey.query(previous) as CFDictionary)
            }
            if settings.needsSync { enqueueSync() }
            else { status = "已配置，开启通知后同步" }
        }
    }

    private enum ConfigError: LocalizedError {
        case previousActive
        var errorDescription: String? { "更换服务前，请先关闭通知并同步到原 Worker，避免旧服务继续推送。" }
    }

    func unlinkLocally() {
        guard let library, !library.settings.notificationsEnabled, !syncing else { return }
        let settings = library.settings
        let previous = settings.workerOrigin
        settings.workerOrigin = ""
        settings.needsSync = false
        settings.lastSync = nil
        if library.save() {
            SecItemDelete(SyncKey.query(previous) as CFDictionary)
            status = "未配置"
        }
    }

    // Keep one in-flight PUT. Coalesce rapid edits, then send the newest state even if a prior PUT failed.
    func enqueueSync() {
        revision += 1
        guard !syncing else { return }
        syncing = true
        Task { await drain() }
    }

    private func drain() async {
        defer { syncing = false }
        guard let library else { return }
        let settings = library.settings
        while true {
            let current = revision
            guard !settings.workerOrigin.isEmpty else { status = "请先配置监控服务"; return }
            settings.needsSync = true
            library.save()
            if settings.notificationsEnabled && deviceToken == nil {
                status = "正在注册 APNs"
                if !registering {
                    registering = true
                    UIApplication.shared.registerForRemoteNotifications()
                }
                return
            }

            let subscription = library.subscription(token: deviceToken)
            status = "正在同步订阅"
            do {
                let key = try SyncKey.read(settings.workerOrigin)
                let request = try subscription.request(origin: settings.workerOrigin, secret: key)
                let (_, response) = try await session.data(for: request)
                let code = (response as? HTTPURLResponse)?.statusCode ?? 0
                if code == 401 || code == 403 { throw SubscriptionError.unauthorized }
                guard code == 204 else { throw SubscriptionError.response(code) }
                if current != revision { continue }
                settings.needsSync = false
                settings.lastSync = Date()
                library.save()
                status = subscription.enabled ? "已同步 \(subscription.cnas.count) 个 CNA" : "已同步关闭"
            } catch {
                if current != revision { continue }
                status = "未同步。\(error.localizedDescription)"
            }
            return
        }
    }
}
