import SwiftUI

private struct CollectionEmptyState: View {
    let symbol: String
    let title: String
    let message: String
    var actionTitle = ""
    var action: (() -> Void)? = nil

    var body: some View {
        ContentUnavailableView {
            VStack(spacing: 16) {
                Image(systemName: symbol)
                    .font(.largeTitle.weight(.medium))
                    .foregroundStyle(Color.intel)
                    .padding(18)
                    .background(Color.intel.opacity(0.1), in: Circle())
                    .accessibilityHidden(true)
                Text(title).font(.title3.bold())
            }
        } description: {
            Text(message).font(.subheadline).foregroundStyle(.secondary)
        } actions: {
            if let action {
                Button(actionTitle, action: action)
                    .buttonStyle(.bordered)
                    .buttonBorderShape(.capsule)
            }
        }
        .multilineTextAlignment(.center)
        .padding(.vertical, 20)
        .listRowInsets(EdgeInsets())
        .listRowBackground(Color.clear)
    }
}

struct FavoritesView: View {
    @Environment(Library.self) private var library
    @State private var query = ""
    @State private var byScore = false
    @State private var kevOnly = false

    private var word: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var order: String { byScore ? "CVSS 从高到低" : "最近收藏" }

    private var entries: [CVE] {
        let term = word
        let records = library.stored.values.filter { $0.favoriteAt != nil }
            .sorted { ($0.favoriteAt ?? .distantPast) > ($1.favoriteAt ?? .distantPast) }
        let items = records.compactMap { record -> CVE? in
            guard let item = record.value, !kevOnly || item.kev == true else { return nil }
            guard term.isEmpty || item.matches(term) || record.tags.localizedCaseInsensitiveContains(term)
                    || record.note.localizedCaseInsensitiveContains(term) else { return nil }
            return item
        }
        return byScore ? items.sorted { ($0.cvss ?? -1) > ($1.cvss ?? -1) } : items
    }

    var body: some View {
        let items = entries
        List {
            if items.isEmpty {
                if !word.isEmpty || kevOnly {
                    CollectionEmptyState(
                        symbol: "magnifyingglass", title: "没有匹配的收藏",
                        message: kevOnly ? "当前只显示 CISA 已知遭利用漏洞目录（KEV）收录的收藏。" : "试试其他 CVE 编号、标签或备注。",
                        actionTitle: "显示全部收藏"
                    ) {
                        query = ""
                        kevOnly = false
                    }
                } else {
                    CollectionEmptyState(
                        symbol: "bookmark", title: "还没有收藏",
                        message: "在漏洞列表向左滑动，或轻点详情页的书签。收藏后，断网也能查看详情。"
                    )
                }
            } else {
                Section {
                    ForEach(items) { item in
                        CVELink(item: item, metadata: library.stored[item.id]?.tags ?? "")
                    }
                } header: {
                    let count = Label("离线可读 · \(items.count) 条", systemImage: "arrow.down.circle.fill")
                        .foregroundStyle(Color.intel)
                    let sorting = Text(kevOnly ? "仅 KEV · \(order)" : order)
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: 8) {
                            count.fixedSize()
                            Spacer(minLength: 0)
                            sorting.fixedSize()
                        }
                        VStack(alignment: .leading, spacing: 4) { count; sorting }
                    }
                    .textCase(nil)
                }
            }
        }
        .listStyle(.insetGrouped)
        .scrollDismissesKeyboard(.interactively)
        .navigationTitle("收藏")
        .navigationDestination(for: CVEDestination.self) { $0.detail }
        .searchable(text: $query, prompt: "搜索漏洞、标签或备注")
        .toolbar {
            Menu {
                Picker("排序", selection: $byScore) {
                    Label("最近收藏", systemImage: "clock").tag(false)
                    Label("CVSS 从高到低", systemImage: "arrow.down").tag(true)
                }
                Toggle("仅显示 KEV 收录项", isOn: $kevOnly)
            } label: {
                Image(systemName: kevOnly ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
                    .accessibilityLabel("排序与筛选")
                    .accessibilityValue(kevOnly ? "\(order)，仅显示 KEV 收录项" : order)
            }
        }
    }
}

struct DirectoryView: View {
    @Environment(Library.self) private var library
    @State private var query = ""
    @State private var following = false
    @State private var entries: [CNA] = []
    @State private var loading = false
    @State private var failure: String?
    @State private var selected: CNA?

    private var word: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }

    private var results: [CNA] {
        let source: [CNA]
        if following {
            let names = Dictionary(uniqueKeysWithValues: entries.map { ($0.id, $0) })
            source = library.follows.values.sorted { $0.followedAt > $1.followedAt }.map {
                names[$0.key] ?? CNA(shortName: $0.shortName, name: $0.name)
            }
        } else {
            source = entries
        }
        let term = word
        guard !term.isEmpty else { return source }
        return source.filter {
            $0.shortName.localizedCaseInsensitiveContains(term) || $0.name.localizedCaseInsensitiveContains(term)
        }
    }

    var body: some View {
        let values = results
        List {
            Picker("目录范围", selection: $following) {
                Text("全部 CNA").tag(false)
                Text("已关注 \(library.follows.count)").tag(true)
            }
            .pickerStyle(.segmented)
            .listRowBackground(Color.clear)
            .listRowInsets(EdgeInsets())

            if !following {
                if let failure {
                    RetryRow(message: "无法更新目录。\(failure)") { Task { await reload() } }
                } else if loading && entries.isEmpty {
                    ProgressView("正在获取 CNA 目录")
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 32)
                        .listRowBackground(Color.clear)
                }
            }

            if !values.isEmpty {
                Section {
                    ForEach(values) { cna in
                        PublisherRow(cna: cna) { selected = cna }
                    }
                } header: {
                    HStack {
                        Text("\(values.count) 家发布机构")
                        Spacer()
                        if following { Text("最近关注优先") }
                    }
                } footer: {
                    subscriptionNote
                }
            } else if following && library.follows.isEmpty {
                CollectionEmptyState(
                    symbol: "building.2", title: "还没有关注的机构",
                    message: "在目录中轻点“关注”，就能在这里快速找到该机构发布的漏洞。",
                    actionTitle: "浏览全部 CNA"
                ) {
                    query = ""
                    following = false
                }
            } else if !word.isEmpty && (following || (!loading && failure == nil)) {
                CollectionEmptyState(
                    symbol: "magnifyingglass", title: "没有匹配的机构",
                    message: following ? "试试在全部 CNA 中搜索机构名称或简称。" : "试试其他机构名称或简称。",
                    actionTitle: following ? "搜索全部 CNA" : "清除搜索"
                ) {
                    if following { following = false } else { query = "" }
                }
            } else if !following && !loading && failure == nil {
                CollectionEmptyState(symbol: "building.2", title: "目录暂时为空", message: "请稍后下拉刷新。")
            }
        }
        .listStyle(.insetGrouped)
        .listSectionSpacing(16)
        .scrollDismissesKeyboard(.interactively)
        .navigationTitle("CNA 目录")
        .navigationDestination(item: $selected) { cna in FeedView(cna: cna) }
        .searchable(text: $query, prompt: "机构名称或简称")
        .task { if entries.isEmpty { await reload() } }
        .refreshable { await reload() }
    }

    @ViewBuilder private var subscriptionNote: some View {
#if PERSONAL_TEAM
        Text("关注保存在本机。个人签名版不支持远程推送。")
#else
        if !library.settings.notificationsEnabled {
            Text("关注保存在本机。可在设置中开启新漏洞通知。")
        } else if library.settings.needsSync {
            Text("关注变更尚未同步到监控服务，请在设置中检查。")
        }
#endif
    }

    @MainActor private func reload() async {
        guard !loading else { return }
        loading = true
        failure = nil
        defer { loading = false }
        do { entries = try await library.provider.directory() }
        catch { if !Task.isCancelled { failure = error.localizedDescription } }
    }
}

private struct PublisherRow: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    let cna: CNA
    let open: () -> Void

    var body: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 10))
            : AnyLayout(HStackLayout(spacing: 16))
        layout {
            // Keep the detail and follow actions independent inside a List row.
            Button(action: open) {
                HStack(spacing: 8) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(cna.shortName).font(.body.weight(.semibold))
                        if !cna.name.isEmpty && cna.name != cna.shortName {
                            Text(cna.name)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                                .lineLimit(typeSize.isAccessibilitySize ? nil : 2)
                        }
                    }
                    Spacer(minLength: 0)
                    Image(systemName: "chevron.forward")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.tertiary)
                        .accessibilityHidden(true)
                }
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHint("查看该机构发布的漏洞")
            FollowButton(shortName: cna.shortName, name: cna.name)
        }
        .padding(.vertical, 2)
    }
}

struct HistoryView: View {
    @Environment(Library.self) private var library
    @Environment(\.calendar) private var calendar

    private var emptyMessage: String {
#if PERSONAL_TEAM
        "个人签名版不支持远程推送。可在 CNA 目录中查看已关注机构的最新漏洞。"
#else
        if library.follows.isEmpty { return "先在 CNA 目录中关注发布机构，再到设置中开启通知。" }
        if !library.settings.notificationsEnabled { return "在设置中开启通知，即可接收已关注机构的新漏洞提醒。" }
        return "已关注机构的新漏洞提醒会保存在这里。打开提醒后，详情可离线查看。"
#endif
    }

    private func dayTitle(_ day: Date) -> String {
        if calendar.isDateInToday(day) { return "今天" }
        if calendar.isDateInYesterday(day) { return "昨天" }
        return day.formatted(.dateTime.year().month().day())
    }

    var body: some View {
        let entries = library.history.values.sorted { $0.receivedAt > $1.receivedAt }
        let groups = Dictionary(grouping: entries) { calendar.startOfDay(for: $0.receivedAt) }
        let days = groups.keys.sorted(by: >)
        List {
            if entries.isEmpty {
                CollectionEmptyState(symbol: "bell", title: "还没有通知", message: emptyMessage)
            } else {
                ForEach(days, id: \.self) { day in
                    let records = groups[day] ?? []
                    let unread = records.filter { !$0.isRead }.count
                    Section {
                        ForEach(records, id: \.cveId) { entry in
                            NavigationLink {
                                DetailView(id: entry.cveId, fromNotification: true)
                            } label: {
                                HistoryRow(entry: entry, cached: library.stored[entry.cveId] != nil)
                            }
                        }
                    } header: {
                        HStack {
                            Text(dayTitle(day)).fontWeight(.semibold)
                            Spacer()
                            if unread > 0 {
                                Text("\(unread) 条未读").foregroundStyle(Color.intel)
                            }
                        }
                        .textCase(nil)
                    } footer: {
                        if day == days.last {
                            Text("这里记录已接收、已打开和启动时仍在通知中心的提醒。已从通知中心清除的提醒可能缺失。")
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle("通知历史")
    }
}

private struct HistoryRow: View {
    let entry: NotificationRecord
    let cached: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) {
                    identifier.fixedSize()
                    Spacer(minLength: 0)
                    badge
                }
                VStack(alignment: .leading, spacing: 6) { identifier; badge }
            }
            if !entry.summary.isEmpty {
                Text(entry.summary)
                    .font(.subheadline)
                    .foregroundStyle(entry.isRead ? Color.secondary : Color.primary)
                    .lineLimit(3)
            }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) {
                    Text(entry.cna).fixedSize()
                    Spacer(minLength: 0)
                    time.fixedSize()
                }
                VStack(alignment: .leading, spacing: 4) { Text(entry.cna); time }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .padding(.vertical, 6)
        .accessibilityElement(children: .combine)
    }

    private var identifier: some View {
        HStack(spacing: 6) {
            if !entry.isRead {
                Image(systemName: "circle.fill")
                    .font(.system(size: 7))
                    .foregroundStyle(Color.intel)
                    .accessibilityLabel("未读")
            }
            Text(entry.cveId)
                .font(.system(.subheadline, design: .monospaced, weight: .semibold))
        }
    }

    private var badge: some View {
        SeverityBadge(severity: Severity(entry.severity))
    }

    private var time: some View {
        HStack(spacing: 8) {
            if cached {
                Image(systemName: "arrow.down.circle.fill")
                    .foregroundStyle(Color.intel)
                    .accessibilityLabel("详情可离线查看")
            }
            Text(entry.receivedAt, style: .time).monospacedDigit()
        }
    }
}
