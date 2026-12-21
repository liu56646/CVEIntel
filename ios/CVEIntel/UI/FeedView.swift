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
    @State private var searchTask: Task<Void, Never>?

    private var session: FeedSession { search ? searchResults : library.latest }
    private var pages: FeedPages { session.preview ?? session.pages }
    private var home: Bool { cna == nil && !search }
    private var waiting: Bool { pages.items.isEmpty && session.loading && session.error == nil }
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
        var available = library.stored.values.compactMap(\.value)
        if search { available += library.latest.pages.items }
        var seen = remote
        let results = available.filter { item in
            guard seen.insert(item.id).inserted else { return false }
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
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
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
        .navigationBarTitleDisplayMode(home ? .inline : .large)
        .navigationDestination(for: CVEDestination.self) { $0.detail }
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                filters
                if home {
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
            if home {
                RiskOverview(items: pages.items, selected: $filter.severity,
                             busy: session.loading, pending: session.provisional.count,
                             refreshed: session.refreshed, failed: session.error != nil)
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
            }
            if search && !browsing {
                if term.isEmpty {
                    Section {
                        suggestion("CVE 编号", "CVE-2024-3094", "number")
                        suggestion("弱点分类", "CWE-79", "square.stack.3d.up")
                        suggestion("厂商或产品", "WebKit", "shippingbox")
                    } header: {
                        Text("搜索示例")
                    } footer: {
                        Label("输入时先查本机收藏、通知缓存和已加载的情报。提交后才会在线搜索。",
                              systemImage: "lock")
                    }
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
                    ForEach(items) { item in
                        CVELink(item: item, provisional: session.provisional.contains(item.id))
                    }
                    if items.isEmpty && !session.loading && session.error == nil && session.refreshed != nil {
                        ContentUnavailableView(
                            filter.active ? "暂无符合条件的记录" : "未找到记录",
                            systemImage: "text.magnifyingglass",
                            description: Text(emptyHint)
                        )
                        if filter.active { Button("清除筛选") { clearFilters() } }
                    }
                    if let error = session.error {
                        RetryRow(message: error) { Task { await load(session.failedOffset) } }
                    } else if waiting && local.isEmpty && cna == nil {
                        ForEach(0..<3, id: \.self) { _ in FeedPlaceholder() }
                    } else if session.loading {
                        HStack {
                            Spacer()
                            ProgressView().controlSize(.small)
                            Text(progressText).font(.footnote).foregroundStyle(.secondary)
                            Spacer()
                        }.padding(.vertical, 10)
                    } else if let next = pages.next {
                        Button { Task { await load(next) } } label: {
                            Label("加载更多", systemImage: "chevron.down").frame(maxWidth: .infinity)
                        }
                    }
                } header: {
                    HStack {
                        Text(waiting ? progressText : "\(filter.order.rawValue) · \(items.count) 条")
                        Spacer()
                        if !home, let refreshed = session.refreshed { Text(refreshed, style: .time) }
                        if home && filter.active {
                            Button("清除筛选") { clearFilters() }
                        }
                    }
                    .textCase(nil)
                } footer: {
                    if !pages.items.isEmpty {
                        Text("筛选和排序适用于已加载的 \(pages.items.count) 条记录。\(search ? "关键词结果由 NVD 提供。" : "")")
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .listSectionSpacing(14)
        .scrollDismissesKeyboard(.interactively)
        .refreshable { await refresh() }
    }

    private func suggestion(_ title: String, _ value: String, _ icon: String) -> some View {
        Button { query = value } label: {
            HStack {
                Image(systemName: icon).frame(width: 28)
                VStack(alignment: .leading, spacing: 3) {
                    Text(value).font(.headline.monospaced()).foregroundStyle(.primary)
                    Text(title).font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Image(systemName: "arrow.up.left")
            }.padding(.vertical, 5)
        }
    }

    private var progressText: String {
        if waiting { return search ? "正在搜索" : "正在获取最新情报" }
        if session.preview == nil { return "正在更新" }
        return session.provisional.isEmpty ? "正在补充情报" : "正在核对 CVE 记录"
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
                chip("全部", selected: !filter.active) { clearFilters() }
                chip("KEV", icon: "bolt.fill", selected: filter.kevOnly) { filter.kevOnly.toggle() }
                if !search { chip("已关注", icon: "star", selected: filter.following) { filter.following.toggle() } }
                chip("未读", icon: "envelope", selected: filter.unread) { filter.unread.toggle() }
                if let band = filter.severity {
                    chip(band.title + " ×", selected: true) { filter.severity = nil }
                }
            }
            .padding(.vertical, 4)
        }
        .listRowInsets(EdgeInsets()).listRowBackground(Color.clear)
        .listRowSeparator(.hidden)
    }

    private func clearFilters() {
        filter = FeedFilter(order: filter.order)
        showTextFilter = false
    }

    private func chip(_ title: String, icon: String? = nil, selected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                if let icon { Image(systemName: icon).font(.caption) }
                Text(title)
            }
                .font(.subheadline.weight(.semibold))
                .padding(.horizontal, 13).padding(.vertical, 8)
                .foregroundStyle(selected ? Color(uiColor: .systemBackground) : Color.primary)
                .background(selected ? Color.intel : Color(uiColor: .secondarySystemGroupedBackground), in: Capsule())
                .frame(minHeight: 44)
                .contentShape(Rectangle())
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
        searchTask?.cancel()
        searchTask = nil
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
        searchTask = Task { await load(0) }
    }

    @MainActor private func load(_ offset: Int) async {
        guard browsing else { return }
        await session.load(library.provider, query: search ? submitted : nil, at: offset)
    }
}

private struct RiskOverview: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    let items: [CVE]
    @Binding var selected: Severity?
    let busy: Bool
    let pending: Int
    let refreshed: Date?
    let failed: Bool

    private let bands: [Severity] = [.critical, .high, .medium, .low]
    private var loading: Bool { items.isEmpty && (busy || refreshed == nil) && !failed }

    var body: some View {
        let counts = Dictionary(grouping: items) { Severity($0.severity) }.mapValues(\.count)
        let columns = Array(repeating: GridItem(.flexible(), spacing: 6), count: typeSize.isAccessibilitySize ? 2 : 4)
        VStack(alignment: .leading, spacing: 12) {
            ViewThatFits(in: .horizontal) {
                HStack {
                    heading.fixedSize()
                    Spacer(minLength: 8)
                    status.fixedSize()
                }
                VStack(alignment: .leading, spacing: 6) { heading; status }
            }
            distribution(counts)
            LazyVGrid(columns: columns, spacing: 8) {
                ForEach(bands) { band in
                    Button { toggle(band) } label: {
                        VStack(spacing: 3) {
                            Text(loading || (failed && items.isEmpty) ? "—" : String(counts[band, default: 0]))
                                .font(.system(.title2, design: .rounded, weight: .bold))
                                .monospacedDigit()
                            HStack(spacing: 5) {
                                Circle().fill(color(band)).frame(width: 7, height: 7)
                                Text(band.title).font(.caption.weight(.medium))
                            }
                        }
                        .frame(maxWidth: .infinity, minHeight: 48)
                        .padding(.vertical, 4)
                        .background(.white.opacity(selected == band ? 0.17 : 0), in: RoundedRectangle(cornerRadius: 12))
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(items.isEmpty)
                    .accessibilityLabel("\(band.title)筛选")
                    .accessibilityValue(items.isEmpty ? "暂无数据" : "\(counts[band, default: 0]) 条")
                    .accessibilityAddTraits(selected == band ? .isSelected : [])
                }
            }
            if counts[.unknown] != nil || counts[Severity.none] != nil {
                HStack(spacing: 15) {
                    ForEach([Severity.unknown, Severity.none]) { band in
                        if let count = counts[band] {
                            Button { toggle(band) } label: {
                                Text("\(band.title) \(count) 条").underline(selected == band)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
                .font(.caption).foregroundStyle(.white.opacity(0.85))
            }
        }
        .padding(16)
        .foregroundStyle(.white)
        .background(
            LinearGradient(colors: [Color(red: 0.055, green: 0.16, blue: 0.21),
                                    Color(red: 0.025, green: 0.29, blue: 0.30)],
                           startPoint: .topLeading, endPoint: .bottomTrailing),
            in: RoundedRectangle(cornerRadius: 22, style: .continuous)
        )
    }

    private var heading: some View {
        Label("风险分布", systemImage: "waveform.path.ecg")
            .font(.subheadline.weight(.semibold))
            .accessibilityAddTraits(.isHeader)
    }

    private var status: some View {
        HStack(spacing: 6) {
            if failed {
                Image(systemName: "exclamationmark.circle")
                Text("更新失败")
            } else if loading || busy {
                ProgressView().controlSize(.mini).tint(.white)
                Text(loading ? "正在连接" : (pending > 0 ? "核对中 · \(pending) 条" : "更新中"))
            } else if let refreshed {
                Text("\(items.count) 条 ·")
                Text(refreshed, style: .time)
                Text("更新")
            }
        }
        .font(.caption.monospacedDigit())
        .foregroundStyle(.white.opacity(0.86))
    }

    private func distribution(_ counts: [Severity: Int]) -> some View {
        GeometryReader { proxy in
            HStack(spacing: 0) {
                ForEach(Severity.allCases) { band in
                    if let count = counts[band] {
                        color(band)
                            .frame(width: proxy.size.width * CGFloat(count) / CGFloat(max(items.count, 1)))
                    }
                }
            }
        }
        .frame(height: 6)
        .background(.white.opacity(0.15))
        .clipShape(Capsule())
        .accessibilityHidden(true)
    }

    private func toggle(_ band: Severity) {
        selected = selected == band ? nil : band
    }

    private func color(_ band: Severity) -> Color {
        switch band {
        case .critical: return Color(red: 1, green: 0.43, blue: 0.53)
        case .high: return Color(red: 1, green: 0.70, blue: 0.36)
        case .medium: return Color(red: 0.69, green: 0.64, blue: 1)
        case .low: return Color(red: 0.29, green: 0.86, blue: 0.72)
        case .none, .unknown: return .white.opacity(0.52)
        }
    }
}

private struct FeedPlaceholder: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Capsule().frame(width: 132, height: 12)
                Spacer()
                Capsule().frame(width: 64, height: 20)
            }
            Capsule().frame(height: 12)
            Capsule().frame(maxWidth: 208, maxHeight: 12)
            Capsule().frame(width: 76, height: 9)
        }
        .padding(.vertical, 10)
        .foregroundStyle(.quaternary)
        .accessibilityHidden(true)
    }
}
