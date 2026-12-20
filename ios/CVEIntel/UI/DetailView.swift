import SwiftUI

struct DetailView: View {
    @Environment(Library.self) private var library
    let id: String
    var seed: CVE? = nil
    var fromNotification = false
    @State private var live: CVE?
    @State private var loading = false
    @State private var failure: String?
    @State private var copied = false
    @State private var withdrewDuringSession = false
    private var withdrawn: Bool { withdrewDuringSession || library.stored[id]?.withdrawn == true }

    private var item: CVE? { live ?? library.stored[id]?.value ?? seed }

    var body: some View {
        List {
            if withdrawn {
                Label("发布方已撤回此 CVE。下方可能仍保留旧资料。", systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange)
            } else if let failure {
                RetryRow(message: failure) { Task { await reload() } }
            }
            if let item {
                if live == nil, let date = library.stored[id]?.savedAt {
                    Label("离线快照 · \(date.formatted(date: .abbreviated, time: .shortened))", systemImage: "internaldrive")
                        .foregroundStyle(.secondary).font(.footnote)
                }
                heading(item)
                metrics(item)
                Section("漏洞描述") {
                    Text(item.summary.isEmpty ? "发布方未提供描述。" : item.summary)
                        .textSelection(.enabled)
                }
                classifications(item)
                if library.isFavorite(id) {
                    Section {
                        NavigationLink { NotesView(id: id) } label: {
                            Label("标签和备注", systemImage: "square.and.pencil")
                        }
                        if let record = library.stored[id] {
                            if !record.tags.isEmpty { Text(record.tags).font(.subheadline).foregroundStyle(Color.intel) }
                            if !record.note.isEmpty { Text(record.note).textSelection(.enabled) }
                        }
                    }
                }
                links(item)
            } else if let note = library.history[id] {
                Section("通知摘要") {
                    SeverityBadge(severity: Severity(note.severity))
                    Text(note.cna).font(.headline)
                    Text(note.summary)
                }
            }
            if loading && item == nil { ProgressView("正在获取详情") }
        }
        .navigationTitle(id)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button {
                    UIPasteboard.general.string = id
                    copied = true
                } label: {
                    Image(systemName: copied ? "checkmark" : "doc.on.doc")
                        .accessibilityLabel(copied ? "已复制" : "复制 CVE 编号")
                }
                if let item {
                    let favorite = library.isFavorite(id)
                    Button {
                        if live == nil { live = item }
                        library.toggleFavorite(item)
                    } label: {
                        Image(systemName: favorite ? "bookmark.fill" : "bookmark")
                            .accessibilityLabel(favorite ? "取消收藏" : "收藏")
                    }
                    .disabled(withdrawn && !favorite)
                }
            }
        }
        .task(id: id) {
            library.markRead(id)
            if fromNotification {
                library.retainNotificationDetail(id)
                // Dismissing the sheet should not cancel a requested offline copy.
                if live == nil { Task { await reload() } }
            } else if live == nil {
                await reload()
            }
        }
        .refreshable { await reload() }
    }

    private func heading(_ item: CVE) -> some View {
        Section {
            VStack(alignment: .leading, spacing: 12) {
                if !item.title.isEmpty && !item.summary.hasPrefix(item.title) {
                    Text(item.title).font(.headline).textSelection(.enabled)
                }
                HStack {
                    SeverityBadge(severity: Severity(item.severity))
                    Spacer()
                    if let published = item.published {
                        Text("发布于 \(published.formatted(date: .abbreviated, time: .omitted))")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                if let updated = item.updated {
                    Text("更新于 \(updated.formatted(date: .abbreviated, time: .shortened))")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }.padding(.vertical, 4)
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Text("发布机构 · CNA").font(.caption).foregroundStyle(.secondary)
                    Text(item.cna.isEmpty ? "暂未提供" : item.cna).font(.body.weight(.medium))
                }
                Spacer()
                if !item.cna.isEmpty { FollowButton(shortName: item.cna) }
            }
        }
    }

    private func metrics(_ item: CVE) -> some View {
        Section {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 14) { indicators(item) }
                VStack(alignment: .leading, spacing: 12) { indicators(item) }
            }.padding(.vertical, 6)
            if !item.ratings.isEmpty {
                DisclosureGroup("CVSS 评分与向量（\(item.ratings.count)）") {
                    ForEach(item.ratings, id: \.self) { rating in
                        Text(rating).font(.caption.monospaced()).textSelection(.enabled)
                    }
                }
            } else if let vector = item.vector {
                Text(vector).font(.caption.monospaced()).textSelection(.enabled)
            }
        } header: {
            Text("风险指标")
        } footer: {
            Text("KEV 表示 CISA 已知遭利用漏洞目录收录状态。EPSS 估计未来 30 天在野利用的概率。破折号表示尚无数据。")
        }
    }

    @ViewBuilder private func classifications(_ item: CVE) -> some View {
        if !item.products.isEmpty || !item.cwes.isEmpty || !item.cpes.isEmpty {
            Section("影响范围与分类") {
                if !item.cwes.isEmpty { Text(item.cwes.joined(separator: " · ")).font(.subheadline.monospaced()) }
                ForEach(item.products, id: \.self) { name in Text(name).font(.subheadline) }
                if !item.cpes.isEmpty {
                    DisclosureGroup("CPE（\(item.cpes.count)）") {
                        ForEach(item.cpes, id: \.self) { cpe in
                            Text(cpe).font(.caption.monospaced()).textSelection(.enabled)
                        }
                    }
                }
            }
        }
        if !item.solutions.isEmpty {
            Section("发布方修复建议") {
                ForEach(item.solutions, id: \.self) { advice in Text(advice).textSelection(.enabled) }
            }
        }
    }

    @ViewBuilder private func indicators(_ item: CVE) -> some View {
        indicator("CVSS", item.scoreText, color: Severity(item.severity).tint)
        indicator("KEV", item.kev.map { $0 ? "已收录" : "未收录" } ?? "—", color: item.kev == true ? .red : .primary)
        indicator("EPSS", item.probabilityText, color: .primary)
    }

    private func indicator(_ title: String, _ value: String, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.caption.weight(.medium)).foregroundStyle(.secondary)
            Text(value).font(.headline.monospacedDigit()).foregroundStyle(color).fixedSize()
        }.frame(maxWidth: .infinity, alignment: .leading)
    }

    private func links(_ item: CVE) -> some View {
        Section {
            if let url = URL(string: "https://www.cve.org/CVERecord?id=\(id)") {
                Link(destination: url) { Label("CVE 官方记录", systemImage: "arrow.up.right.square") }
            }
            ForEach(item.references, id: \.self) { url in
                Link(destination: url) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(url.host ?? "外部链接").font(.subheadline.weight(.medium))
                        Text(url.absoluteString).lineLimit(2).font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
        } header: {
            Text("参考资料")
        } footer: {
            Text("点击将打开外部网站。请核对域名和发布方，以厂商安全公告及修复说明为准。")
        }
    }

    @MainActor private func reload() async {
        guard !loading else { return }
        loading = true
        failure = nil
        defer { loading = false }
        do {
            var fresh = try await library.provider.detail(id)
            guard !Task.isCancelled else { return }
            if let previous = item { fresh.preserveSupplement(from: previous) }
            withdrewDuringSession = false
            live = fresh
            library.cache(fresh, fromNotification: fromNotification)
        } catch IntelError.withdrawn {
            withdrewDuringSession = true
            library.markWithdrawn(id)
        } catch {
            if !Task.isCancelled { failure = "未能更新。\(error.localizedDescription)" }
        }
    }
}

private struct NotesView: View {
    @Environment(Library.self) private var library
    @Environment(\.dismiss) private var dismiss
    let id: String
    @State private var tags = ""
    @State private var note = ""

    var body: some View {
        Form {
            Section("标签") { TextField("用逗号分隔", text: $tags) }
            Section("备注") { TextEditor(text: $note).frame(minHeight: 160) }
            Text("内容仅保存在本机，取消收藏时一并删除。").font(.footnote).foregroundStyle(.secondary)
        }
        .navigationTitle("标签和备注")
        .onAppear {
            tags = library.stored[id]?.tags ?? ""
            note = library.stored[id]?.note ?? ""
        }
        .toolbar {
            Button("保存") {
                library.annotate(id: id, tags: tags, note: note)
                if library.failure == nil { dismiss() }
            }
        }
    }
}
