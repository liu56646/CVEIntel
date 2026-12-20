import SwiftUI

struct FeedView: View {
    @Environment(Library.self) private var library
    var search = false
    var cna: CNA?
    @State private var query = ""
    @State private var submitted = ""
    @State private var filter = FeedFilter()
    @State private var showTextFilter = false
    @State private var searchResults = FeedSession()

    private var session: FeedSession { search ? searchResults : library.latest }
    private var pages: FeedPages { session.pages }
    private var term: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var browsing: Bool { !search || (!submitted.isEmpty && submitted == term) }
    private var candidates: [CVE] {
        guard let cna else { return pages.items }
        return pages.items.filter { $0.cna == cna.id }
    }
    private var visible: [CVE] {
        filter.apply(to: candidates, follows: Set(library.follows.keys), read: library.read)
    }
    private var localMatches: [CVE] {
        guard cna != nil || (search && !term.isEmpty) else { return [] }
        let remote = Set(pages.items.map(\.id))
        let results = library.stored.values.compactMap(\.value).filter { item in
            guard !remote.contains(item.id) else { return false }
            if let cna { return item.cna == cna.id }
            return item.matches(term)
        }
        return filter.apply(to: results, follows: Set(library.follows.keys), read: library.read)
    }

    var body: some View {
        Group {
            if search {
                list.searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always),
                                prompt: "CVE 编号、CWE 或关键词")
                    .onSubmit(of: .search) { submit() }
                    .onChange(of: query) { _, _ in
                        if term != submitted { reset() }
                    }
            } else {
                list.onAppear {
                    if session.refreshed == nil, !session.loading { Task { await load(0) } }
                }
            }
        }
        .navigationTitle(cna?.shortName ?? (search ? "搜索" : "漏洞情报"))
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                filters
                if cna == nil && !search {
                    NavigationLink {
                        HistoryView()
                    } label: {
                        Image(systemName: library.history.values.contains(where: { !$0.isRead }) ? "bell.badge.fill" : "bell")
                            .accessibilityLabel("通知历史")
                    }
                }
            }
        }
    }

    private var list: some View {
        let items = visible
        let local = localMatches
        return List {
            if let cna { cnaHeader(cna) }
            if search && !browsing {
                if term.isEmpty {
                    ContentUnavailableView("查找漏洞", systemImage: "magnifyingglass",
                        description: Text("输入编号或关键词。先匹配本地详情，提交后查询公开数据源。"))
                        .listRowBackground(Color.clear)
                } else {
                    Button { submit() } label: {
                        Label("在线搜索“\(term)”", systemImage: "magnifyingglass")
                    }
                }
            }
            if !local.isEmpty {
                Section("本地匹配") {
                    ForEach(local) { item in CVELink(item: item) }
                }
            }
            if browsing {
                if cna == nil { quickFilters }
                if showTextFilter {
                    HStack {
                        TextField("在已加载数据中筛选 CNA、产品、CWE", text: $filter.term)
                            .textInputAutocapitalization(.never).autocorrectionDisabled()
                        Button {
                            filter.term = ""
                            showTextFilter = false
                        } label: {
                            Image(systemName: "xmark.circle.fill").accessibilityLabel("清除文字筛选")
                        }.buttonStyle(.plain)
                    }
                }
                Section {
                    ForEach(items) { item in CVELink(item: item) }
                    if items.isEmpty && !session.loading && session.error == nil && session.refreshed != nil {
                        ContentUnavailableView(
                            filter.active ? "暂无符合条件的记录" : "未找到记录",
                            systemImage: "text.magnifyingglass",
                            description: Text(emptyHint)
                        )
                        if filter.active { Button("清除筛选") { filter = FeedFilter() } }
                    }
                    if let error = session.error {
                        RetryRow(message: error) { Task { await load(session.failedOffset) } }
                    } else if session.loading {
                        HStack { Spacer(); ProgressView().padding(.vertical, 8); Spacer() }
                    } else if let next = pages.next {
                        Button { Task { await load(next) } } label: {
                            Label("加载更多", systemImage: "chevron.down").frame(maxWidth: .infinity)
                        }
                    }
                } header: {
                    HStack {
                        Text("\(filter.order.rawValue) · \(items.count) 条")
                        Spacer()
                        if let refreshed = session.refreshed { Text(refreshed, style: .time) }
                    }
                } footer: {
                    if !pages.items.isEmpty {
                        Text("筛选和排序适用于已加载的 \(pages.items.count) 条记录。\(search ? "关键词结果由 NVD 提供。" : "")")
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .refreshable { await refresh() }
    }

    private var emptyHint: String {
        if pages.next != nil { return "已加载的记录中没有匹配项。可继续加载下一页。" }
        if cna != nil { return "近期新增记录中暂未找到该 CNA 发布的漏洞。" }
        return search ? "请尝试完整的 CVE 编号或英文关键词。" : "下拉刷新以查看最新情报。"
    }

    private func cnaHeader(_ cna: CNA) -> some View {
        Section {
            VStack(alignment: .leading, spacing: 12) {
                Text(cna.name.isEmpty ? cna.shortName : cna.name).font(.headline)
                HStack {
                    FollowButton(shortName: cna.shortName, name: cna.name)
                    Spacer()
                    if let date = candidates.compactMap(\.published).max() {
                        Text("最近发布 \(date.formatted(date: .abbreviated, time: .omitted))")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
#if !PERSONAL_TEAM
                if let follow = library.follows[cna.id] {
                    NavigationLink { NotificationRulesView(cna: follow) } label: {
                        Label(follow.muted ? "已静音 · 通知条件" : "通知条件", systemImage: follow.muted ? "bell.slash" : "bell")
                            .font(.subheadline)
                    }
                }
#endif
            }.padding(.vertical, 4)
        } footer: {
            Text("仅统计已加载的近期新增 CVE。")
        }
    }

    private var quickFilters: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                chip("全部", selected: !filter.active) { filter = FeedFilter(order: filter.order) }
                chip("KEV", selected: filter.kevOnly) { filter.kevOnly.toggle() }
                if !search { chip("已关注", selected: filter.following) { filter.following.toggle() } }
                chip("未读", selected: filter.unread) { filter.unread.toggle() }
                if let band = filter.severity {
                    chip(band.title + " ×", selected: true) { filter.severity = nil }
                }
            }
        }
        .listRowInsets(EdgeInsets()).listRowBackground(Color.clear)
    }

    private func chip(_ title: String, selected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.subheadline.weight(.medium))
                .padding(.horizontal, 15).padding(.vertical, 9)
                .foregroundStyle(selected ? Color(uiColor: .systemBackground) : Color.primary)
                .background(selected ? Color.intel : Color(uiColor: .secondarySystemGroupedBackground), in: Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private var filters: some View {
        Menu {
            Picker("排序", selection: $filter.order) {
                ForEach(FeedOrder.allCases) { order in Text(order.rawValue).tag(order) }
            }
            Picker("严重性", selection: $filter.severity) {
                Text("全部等级").tag(nil as Severity?)
                ForEach(Severity.allCases) { band in Text(band.title).tag(Optional(band)) }
            }.pickerStyle(.menu)
            Toggle("仅 KEV", isOn: $filter.kevOnly)
            if !search && cna == nil { Toggle("仅已关注 CNA", isOn: $filter.following) }
            Toggle("仅未读", isOn: $filter.unread)
            Button("按 CNA、厂商、产品或 CWE 筛选") { showTextFilter = true }
            Button("重置") { filter = FeedFilter(); showTextFilter = false }
        } label: {
            Image(systemName: filter.active ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
                .accessibilityLabel("排序与筛选")
        }
    }

    private func reset() {
        submitted = ""
        searchResults = FeedSession()
    }

    @MainActor private func refresh() async {
        if browsing && !session.loading { await load(0) }
    }

    private func submit() {
        guard !term.isEmpty else { return }
        reset()
        submitted = term
        Task { await load(0) }
    }

    @MainActor private func load(_ offset: Int) async {
        let state = session
        guard browsing, !state.loading else { return }
        state.loading = true
        state.error = nil
        defer { state.loading = false }
        do {
            let page: CVEPage
            if search {
                page = try await library.provider.search(submitted, offset: offset)
            } else {
                page = try await library.provider.latest(offset: offset)
            }
            guard !Task.isCancelled else { return }
            state.pages.accept(page, at: offset)
            state.refreshed = Date()
        } catch {
            guard !Task.isCancelled else { return }
            state.error = error.localizedDescription
            state.failedOffset = offset
        }
    }
}
