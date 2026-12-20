import SwiftUI

struct FavoritesView: View {
    @Environment(Library.self) private var library
    @State private var query = ""
    @State private var byScore = false
    @State private var kevOnly = false

    private var entries: [CVE] {
        let word = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let records = library.stored.values.filter { $0.favoriteAt != nil }
            .sorted { ($0.favoriteAt ?? .distantPast) > ($1.favoriteAt ?? .distantPast) }
        let items = records.compactMap { record -> CVE? in
            guard let item = record.value, !kevOnly || item.kev == true else { return nil }
            guard word.isEmpty || item.matches(word) || record.tags.localizedCaseInsensitiveContains(word)
                    || record.note.localizedCaseInsensitiveContains(word) else { return nil }
            return item
        }
        return byScore ? items.sorted { ($0.cvss ?? -1) > ($1.cvss ?? -1) } : items
    }

    var body: some View {
        let items = entries
        List {
            if items.isEmpty {
                if !query.isEmpty || kevOnly {
                    ContentUnavailableView("未找到匹配的收藏", systemImage: "bookmark.slash",
                                           description: Text("请更换关键词或清除筛选。"))
                } else {
                    ContentUnavailableView("暂无收藏", systemImage: "bookmark",
                        description: Text("在漏洞详情轻点书签，或在列表中左滑收藏。收藏的详情可离线阅读。"))
                }
            } else {
                Section {
                    ForEach(items) { item in
                        CVELink(item: item, metadata: library.stored[item.id]?.tags ?? "")
                    }
                } header: {
                    Text("\(items.count) 条离线收藏 · \(byScore ? "CVSS 最高" : "最近收藏")")
                }
            }
        }
        .navigationTitle("收藏")
        .searchable(text: $query, prompt: "搜索收藏、标签或备注")
        .toolbar {
            Menu {
                Picker("排序", selection: $byScore) {
                    Text("最近收藏").tag(false)
                    Text("CVSS 最高").tag(true)
                }
                Toggle("仅 KEV", isOn: $kevOnly)
            } label: {
                Image(systemName: kevOnly ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
                    .accessibilityLabel("排序与筛选")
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

    private var results: [CNA] {
        let word = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let names = Dictionary(uniqueKeysWithValues: entries.map { ($0.id, $0) })
        let followed = library.follows.values.sorted { $0.followedAt > $1.followedAt }.map {
            names[$0.key] ?? CNA(shortName: $0.shortName, name: $0.name)
        }
        let source = following ? followed : entries
        return source.filter {
            word.isEmpty || $0.shortName.localizedCaseInsensitiveContains(word) || $0.name.localizedCaseInsensitiveContains(word)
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
            .listRowBackground(Color.clear).listRowInsets(EdgeInsets())
            if !following {
                if let failure { RetryRow(message: failure) { Task { await reload() } } }
                if loading && entries.isEmpty { ProgressView("正在获取 CNA 目录") }
            }
            if values.isEmpty && (following || (!loading && failure == nil)) {
                ContentUnavailableView(
                    query.isEmpty ? "还没有关注的 CNA" : "没有匹配的 CNA",
                    systemImage: "building.2",
                    description: Text(query.isEmpty ? "在全部 CNA 中关注发布机构。" : "可按完整名称或简称查找。")
                )
            }
            Section {
                ForEach(values) { cna in
                    HStack(spacing: 10) {
                        NavigationLink {
                            FeedView(cna: cna)
                        } label: {
                            VStack(alignment: .leading, spacing: 5) {
                                Text(cna.shortName).font(.headline)
                                if !cna.name.isEmpty && cna.name != cna.shortName {
                                    Text(cna.name).font(.caption).foregroundStyle(.secondary)
                                }
                            }.padding(.vertical, 4)
                        }
                        FollowButton(shortName: cna.shortName, name: cna.name)
                    }
                }
            } header: {
                if !values.isEmpty { Text("\(values.count) 个发布机构") }
            } footer: {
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
        }
        .navigationTitle("CNA 目录")
        .searchable(text: $query, prompt: "机构名称或简称")
        .task { if entries.isEmpty { await reload() } }
        .refreshable { await reload() }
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

struct HistoryView: View {
    @Environment(Library.self) private var library

    var body: some View {
        let entries = library.history.values.sorted { $0.receivedAt > $1.receivedAt }
        List {
            if entries.isEmpty {
                ContentUnavailableView("暂无通知", systemImage: "bell",
                    description: Text("关注 CNA 并开启远程通知后，新漏洞提醒会显示在这里。"))
            } else {
                Section {
                    ForEach(entries, id: \.cveId) { entry in
                        NavigationLink {
                            DetailView(id: entry.cveId, fromNotification: true)
                        } label: {
                            VStack(alignment: .leading, spacing: 8) {
                                HStack {
                                    if !entry.isRead { Circle().fill(Color.intel).frame(width: 7, height: 7) }
                                    Text(entry.cveId).font(.subheadline.monospaced().weight(.semibold))
                                    Spacer()
                                    SeverityBadge(severity: Severity(entry.severity))
                                }
                                Text(entry.summary).font(.subheadline).lineLimit(3)
                                HStack {
                                    Text(entry.cna)
                                    Spacer()
                                    Text(entry.receivedAt, format: .dateTime.month().day().hour().minute())
                                }.font(.caption).foregroundStyle(.secondary)
                            }.padding(.vertical, 6)
                        }
                    }
                } footer: {
                    Text("包含已接收、已点开和启动时仍在系统通知中心的提醒。已被系统或用户清除的提醒可能缺失。")
                }
            }
        }.navigationTitle("通知历史")
    }
}
