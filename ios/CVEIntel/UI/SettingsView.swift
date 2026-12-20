import SwiftUI
import UserNotifications

struct SettingsView: View {
    @Environment(Library.self) private var library
    @EnvironmentObject private var push: PushController
    @State private var requesting = false
    @State private var confirmClear = false
    private var settings: AppSettings { library.settings }
#if DEBUG && targetEnvironment(simulator)
    @State private var permissionStatus = ""
#endif

    var body: some View {
        Form {
            Section {
#if PERSONAL_TEAM
                Label("个人签名版不支持 APNs", systemImage: "bell.slash")
                Text("关注及收藏保存在本机。要接收远程提醒，请安装已配置推送权限的开发者版本。")
                    .font(.footnote).foregroundStyle(.secondary)
#else
                NavigationLink { ServiceView() } label: {
                    LabeledContent("监控服务", value: settings.workerOrigin.isEmpty ? "未配置" : "已配置")
                }
                Toggle("新漏洞通知", isOn: Binding(get: { settings.notificationsEnabled }, set: { value in
                    if value {
                        requesting = true
                        Task { await push.enable(); requesting = false }
                    } else {
                        library.setNotifications(false)
                    }
                }))
                .disabled(requesting || settings.workerOrigin.isEmpty)
#endif
                if push.denied, let url = URL(string: UIApplication.openNotificationSettingsURLString) {
                    Link("前往系统设置允许通知", destination: url)
                }
#if !PERSONAL_TEAM
                NavigationLink("全局通知条件") { NotificationRulesView() }
#endif
                NavigationLink("通知历史") { HistoryView() }
                if !settings.workerOrigin.isEmpty {
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(push.status).font(.footnote)
                            if let time = settings.lastSync {
                                Text("上次同步 \(time.formatted(date: .abbreviated, time: .shortened))")
                                    .foregroundStyle(.secondary).font(.caption)
                            }
                        }
                        Spacer()
                        if push.syncing { ProgressView() }
                        else if settings.needsSync || settings.notificationsEnabled {
                            Button("同步", action: push.enqueueSync).buttonStyle(.bordered)
                        }
                    }
                }
            } header: {
                Text("远程通知")
            } footer: {
#if !PERSONAL_TEAM
                if settings.needsSync {
                    Text("本机变更尚未同步，服务端仍可能按旧设置推送。联网后请点同步，或重新打开本应用。")
                        .foregroundStyle(.orange)
                } else if settings.workerOrigin.isEmpty {
                    Text("连接自用 Worker 后可开启 APNs 提醒。浏览、收藏和本地关注无需配置服务。")
                } else {
                    Text("已关注 \(library.follows.count) 个 CNA。单个机构的静音和阈值可在 CNA 详情中设置。")
                }
#endif
            }
            Section("本机存储") {
                LabeledContent("收藏详情", value: "\(library.stored.values.filter { $0.favoriteAt != nil }.count) 条")
                LabeledContent("详情快照", value: ByteCountFormatter.string(
                    fromByteCount: Int64(library.stored.values.reduce(0) { $0 + $1.snapshot.count }), countStyle: .file))
                Button("清理通知详情缓存", role: .destructive) { confirmClear = true }
                    .disabled(!library.stored.values.contains { $0.fromNotification })
            }
            Section {
                NavigationLink("数据源与连接检查") { SourceView() }
                NavigationLink("隐私与免责声明") { LegalView() }
            }
#if DEBUG && targetEnvironment(simulator)
            Section {
                Button("请求模拟器通知权限") {
                    Task {
                        do {
                            let granted = try await UNUserNotificationCenter.current()
                                .requestAuthorization(options: [.alert, .sound])
                            permissionStatus = granted ? "已授权，请退到主屏幕后用 simctl 发送样例。" : "请在系统设置中允许通知。"
                        } catch { permissionStatus = error.localizedDescription }
                    }
                }
                if !permissionStatus.isEmpty { Text(permissionStatus).font(.footnote) }
            } header: { Text("模拟器调试") }
#endif
        }
        .navigationTitle("设置")
        .confirmationDialog("清理通知详情缓存？", isPresented: $confirmClear, titleVisibility: .visible) {
            Button("清理缓存", role: .destructive, action: library.clearNotificationCache)
            Button("取消", role: .cancel) {}
        } message: {
            Text("保留收藏、标签、备注和通知历史。其他通知详情需联网重新加载。")
        }
    }
}

private struct ServiceView: View {
    @Environment(Library.self) private var library
    @EnvironmentObject private var push: PushController
    @Environment(\.dismiss) private var dismiss
    @State private var address = ""
    @State private var secret = ""
    @State private var message: String?
    @State private var confirmUnlink = false

    var body: some View {
        Form {
            Section {
                TextField("https://…workers.dev", text: $address)
                    .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                SecureField("同步密钥", text: $secret)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
            } header: {
                Text("私人 Worker")
            } footer: {
                Text("仅填写你控制的 HTTPS 根地址与 SYNC_SECRET。同步密钥保存在本机钥匙串。请勿在此输入 Apple 的 .p8 私钥。")
            }
            if let message { Text(message).foregroundStyle(.red).font(.footnote) }
            Button("保存配置") {
                do {
                    try push.configure(address: address, secret: secret)
                    secret = ""
                    if library.failure == nil { dismiss() }
                } catch { message = error.localizedDescription }
            }.disabled(secret.isEmpty || address.isEmpty || push.syncing)
            if !library.settings.workerOrigin.isEmpty && !library.settings.notificationsEnabled {
                Button("移除本机连接", role: .destructive) { confirmUnlink = true }
                    .disabled(push.syncing)
            }
        }
        .navigationTitle("监控服务")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { address = library.settings.workerOrigin }
        .confirmationDialog("仅移除本机连接？", isPresented: $confirmUnlink, titleVisibility: .visible) {
            Button("移除连接和同步密钥", role: .destructive) {
                push.unlinkLocally()
                if library.settings.workerOrigin.isEmpty { dismiss() }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("此操作不会联系原服务。如果关闭通知未成功同步，原 Worker 仍可能发送提醒。请在原服务停用订阅。")
        }
    }
}

struct NotificationRulesView: View {
    @Environment(Library.self) private var library
    @Environment(\.dismiss) private var dismiss
    var cna: FollowedCNA? = nil
    @State private var minimum = 0
    @State private var kevOnly = false
    @State private var muted = false
    @State private var quiet = false
    @State private var start = 1320
    @State private var end = 480
    @State private var zone = TimeZone.current.identifier

    var body: some View {
        Form {
            if let cna { Toggle("静音 \(cna.shortName)", isOn: $muted) }
            Section {
                Picker("CVSS 下限", selection: $minimum) {
                    Text("不限，含未评级").tag(0)
                    Text("4.0 · 中危及以上").tag(4)
                    Text("7.0 · 高危及以上").tag(7)
                    Text("9.0 · 严重").tag(9)
                }
                Toggle("仅 CISA KEV", isOn: $kevOnly)
            } footer: {
                Text("全局与单个 CNA 的条件须同时满足。仅在处理新 CVE 时判断 KEV，之后补录不再提醒。")
            }
            .disabled(muted)
            if cna == nil {
                Section {
                    Toggle("启用静默时段", isOn: $quiet)
                    if quiet {
                        DatePicker("开始", selection: clock($start), displayedComponents: .hourAndMinute)
                        DatePicker("结束", selection: clock($end), displayedComponents: .hourAndMinute)
                        LabeledContent("时区", value: zone)
                        if zone != TimeZone.current.identifier {
                            Button("改用当前时区") { zone = TimeZone.current.identifier }
                        }
                        if start == end { Text("开始和结束时间须不同。").foregroundStyle(.red) }
                    }
                } footer: { Text("静默时段内暂停检查，结束后按顺序处理积压的新增记录。支持跨午夜。") }
            }
        }
        .navigationTitle(cna?.shortName ?? "全局通知条件")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            let settings = library.settings
            minimum = cna?.minimumScore ?? settings.minimumScore
            kevOnly = cna?.kevOnly ?? settings.kevOnly
            muted = cna?.muted ?? false
            quiet = settings.quietEnabled
            start = settings.quietStart
            end = settings.quietEnd
            if quiet { zone = settings.quietTimeZone }
        }
        .toolbar {
            Button("保存") {
                if let cna {
                    cna.minimumScore = minimum
                    cna.kevOnly = kevOnly
                    cna.muted = muted
                } else {
                    let settings = library.settings
                    settings.minimumScore = minimum
                    settings.kevOnly = kevOnly
                    settings.quietEnabled = quiet
                    settings.quietStart = start
                    settings.quietEnd = end
                    settings.quietTimeZone = zone
                }
                library.saveRules()
                if library.failure == nil { dismiss() }
            }
            .disabled(cna == nil && quiet && start == end)
        }
    }

    private func clock(_ minutes: Binding<Int>) -> Binding<Date> {
        Binding(get: {
            let value = minutes.wrappedValue
            return Calendar.current.date(bySettingHour: value / 60, minute: value % 60, second: 0, of: Date()) ?? Date()
        }, set: { date in
            let components = Calendar.current.dateComponents([.hour, .minute], from: date)
            minutes.wrappedValue = (components.hour ?? 0) * 60 + (components.minute ?? 0)
        })
    }
}
