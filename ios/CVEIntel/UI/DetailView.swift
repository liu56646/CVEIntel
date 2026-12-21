import SwiftUI

struct DetailView: View {
    @Environment(Library.self) private var library
    let id: String
    var seed: CVE? = nil
    var preview: CVE? = nil
    var fromNotification = false
    @State private var live: CVE?
    @State private var retained: CVE?
    @State private var snapshotDate: Date?
    @State private var loading = false
    @State private var failure: String?
    @State private var copied = false
    @State private var withdrewDuringSession = false
    private var withdrawn: Bool { withdrewDuringSession || library.stored[id]?.withdrawn == true }

    private var item: CVE? { live ?? library.stored[id]?.value ?? retained ?? seed }

    var body: some View {
        List {
            if withdrawn {
                Label {
                    Text("发布方已撤回此 CVE。下方资料仅供回顾。")
                        .font(.subheadline.weight(.medium))
                } icon: {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                }
            } else if let failure {
                RetryRow(message: failure) { Task { await reload() } }
            }
            if let item {
                heading(item)
                metrics(item)
                Section("漏洞描述") {
                    Text(item.summary.isEmpty ? "发布方未提供描述。" : item.summary)
                        .lineSpacing(5)
                        .padding(.vertical, 5)
                        .textSelection(.enabled)
                }
                classifications(item)
                if library.isFavorite(id) {
                    Section {
                        NavigationLink { NotesView(id: id) } label: {
                            Label {
                                Text("标签和备注").font(.headline)
                            } icon: {
                                Image(systemName: "square.and.pencil").foregroundStyle(Color.intel)
                            }
                        }
                        if let record = library.stored[id] {
                            if !record.tags.isEmpty {
                                Label(record.tags, systemImage: "tag")
                                    .font(.subheadline).foregroundStyle(Color.intel)
                            }
                            if !record.note.isEmpty { Text(record.note).lineSpacing(4).textSelection(.enabled) }
                        }
                    }
                }
                links(item)
            } else if let preview, !withdrawn {
                Section("索引摘要 · 待核对") {
                    SeverityBadge(severity: Severity(preview.severity), score: preview.cvss == nil ? nil : preview.scoreText)
                    if !preview.title.isEmpty { Text(preview.title).font(.headline) }
                    if let product = preview.products.first { Text(product).foregroundStyle(.secondary) }
                }
            } else if let note = library.history[id] {
                Section("通知摘要") {
                    SeverityBadge(severity: Severity(note.severity))
                    Text(note.cna).font(.headline)
                    Text(note.summary)
                }
            }
            if loading && item == nil {
                ProgressView("正在获取详情")
                    .frame(maxWidth: .infinity).padding(.vertical, 32)
                    .listRowBackground(Color.clear)
            }
        }
        .listStyle(.insetGrouped)
        .listSectionSpacing(16)
        .navigationTitle(id)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button {
                    UIPasteboard.general.string = id
                    copied = true
                } label: {
                    Image(systemName: copied ? "checkmark" : "doc.on.doc")
                        .contentTransition(.symbolEffect(.replace))
                        .accessibilityLabel(copied ? "已复制" : "复制 CVE 编号")
                }
                if let item {
                    let favorite = library.isFavorite(id)
                    Button {
                        if live == nil {
                            retained = item
                            snapshotDate = library.stored[id]?.savedAt
                        }
                        library.toggleFavorite(item)
                    } label: {
                        Image(systemName: favorite ? "bookmark.fill" : "bookmark")
                            .contentTransition(.symbolEffect(.replace))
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
        .refreshable { await reload(refresh: true) }
    }

    private func heading(_ item: CVE) -> some View {
        Section {
            VStack(alignment: .leading, spacing: 12) {
                if live == nil, let date = library.stored[id]?.savedAt ?? snapshotDate {
                    Label("离线快照 · \(date.formatted(date: .abbreviated, time: .shortened))", systemImage: "internaldrive")
                        .font(.footnote.weight(.medium))
                        .foregroundStyle(Color.intel)
                }
                // A record without a formal title may use the opening of its description.
                if !item.title.isEmpty && !item.summary.hasPrefix(item.title) {
                    headline(item.title)
                } else if let product = item.products.first {
                    headline(product)
                } else if !item.title.isEmpty {
                    headline(item.title + (item.title.count < item.summary.count ? "…" : ""))
                }
                if item.published != nil || item.updated != nil {
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: 16) { dates(item) }.fixedSize(horizontal: true, vertical: false)
                        VStack(alignment: .leading, spacing: 4) { dates(item) }
                    }
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                }
                Divider()
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 12) {
                        issuer(item).fixedSize(horizontal: true, vertical: false)
                        Spacer(minLength: 0)
                        if !item.cna.isEmpty { FollowButton(shortName: item.cna) }
                    }
                    VStack(alignment: .leading, spacing: 10) {
                        issuer(item)
                        if !item.cna.isEmpty { FollowButton(shortName: item.cna) }
                    }
                }
            }
            .padding(.vertical, 5)
        }
    }

    private func headline(_ title: String) -> some View {
        Text(title)
            .font(.title3.weight(.semibold))
            .lineSpacing(3)
            .accessibilityAddTraits(.isHeader)
            .textSelection(.enabled)
    }

    @ViewBuilder private func dates(_ item: CVE) -> some View {
        if let published = item.published {
            Text("发布 \(published.formatted(date: .numeric, time: .omitted))")
        }
        if let updated = item.updated {
            Text("更新 \(updated.formatted(date: .numeric, time: .shortened))")
        }
    }

    private func issuer(_ item: CVE) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "building.2.fill")
                .font(.title3)
                .foregroundStyle(Color.intel)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text("发布机构 · CNA").font(.caption).foregroundStyle(.secondary)
                Text(item.cna.isEmpty ? "暂未提供" : item.cna)
                    .font(.subheadline.weight(.semibold))
            }
        }
        .accessibilityElement(children: .combine)
    }

    private func metrics(_ item: CVE) -> some View {
        Section {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Text("风险指标").font(.headline).accessibilityAddTraits(.isHeader)
                    Spacer()
                    SeverityBadge(severity: Severity(item.severity))
                }
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 20) {
                        scoreDial(item)
                        VStack(alignment: .leading, spacing: 10) {
                            exposure(item)
                            Divider()
                            probability(item)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    VStack(alignment: .leading, spacing: 12) {
                        signal("CVSS", value: item.cvss == nil ? "暂无评分" : item.scoreText)
                        exposure(item)
                        probability(item)
                    }
                }
            }
            .padding(.vertical, 6)
            DisclosureGroup("指标说明与评分明细") {
                Text("KEV 表示 CISA 已知遭利用漏洞目录的收录状态。EPSS 估计未来 30 天内漏洞被实际利用的概率。")
                    .font(.footnote).lineSpacing(3).foregroundStyle(.secondary)
                if !item.ratings.isEmpty {
                    ForEach(item.ratings, id: \.self) { rating in
                        Text(rating).font(.caption.monospaced()).textSelection(.enabled)
                    }
                } else if let vector = item.vector {
                    Text(vector).font(.caption.monospaced()).textSelection(.enabled)
                }
            }
            .font(.subheadline)
        }
    }

    private func scoreDial(_ item: CVE) -> some View {
        let tint = Severity(item.severity).tint
        return VStack(spacing: 0) {
            Text(item.scoreText).font(.system(.largeTitle, design: .rounded, weight: .bold))
                .monospacedDigit()
            Text("CVSS").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
        }
        .padding(20)
        .frame(minWidth: 110, minHeight: 110)
        .fixedSize()
        .background {
            ZStack {
                if let score = item.cvss {
                    Circle().trim(from: 0, to: 0.75)
                        .stroke(Color.secondary.opacity(0.16), style: StrokeStyle(lineWidth: 9, lineCap: .round))
                    if score > 0 {
                        Circle().trim(from: 0, to: 0.75 * CGFloat(min(score, 10)) / 10)
                            .stroke(tint, style: StrokeStyle(lineWidth: 9, lineCap: .round))
                    }
                } else {
                    Circle().trim(from: 0, to: 0.75)
                        .stroke(Color.secondary.opacity(0.4), style: StrokeStyle(lineWidth: 5, lineCap: .round, dash: [2, 9]))
                }
            }
            .padding(5)
            .rotationEffect(.degrees(135))
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("CVSS")
        .accessibilityValue(item.cvss == nil ? "暂无评分" : "\(item.scoreText) 分，满分 10 分")
    }

    private func exposure(_ item: CVE) -> some View {
        signal("CISA KEV", value: item.kev.map { $0 ? "已收录" : "未收录" } ?? (loading ? "查询中" : "暂无数据"),
               highlight: item.kev == true)
    }

    private func probability(_ item: CVE) -> some View {
        signal("EPSS · 30 天", value: item.epss == nil ? (loading ? "查询中" : "暂无数据") : item.probabilityText)
    }

    private func signal(_ title: String, value: String, highlight: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.caption.weight(.medium)).foregroundStyle(.secondary)
            HStack(spacing: 4) {
                if highlight { Image(systemName: "bolt.fill").foregroundStyle(.red) }
                Text(value).font(.headline.monospacedDigit())
            }
        }
        .accessibilityElement(children: .combine)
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

    private func links(_ item: CVE) -> some View {
        Section {
            if let url = URL(string: "https://www.cve.org/CVERecord?id=\(id)") {
                reference(url, official: true)
            }
            ForEach(item.references, id: \.self) { url in
                reference(url)
            }
        } header: {
            Text("参考资料")
        } footer: {
            Text("长按可复制链接。打开外部网站前，请核对域名和发布方。")
        }
    }

    private func reference(_ url: URL, official: Bool = false) -> some View {
        Link(destination: url) {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(official ? "CVE 官方记录" : (url.host ?? "外部链接"))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(official ? Color.intel : Color.primary)
                    Text(url.absoluteString)
                        .font(.caption).foregroundStyle(.secondary)
                        .lineLimit(2).truncationMode(.middle)
                }
                Spacer(minLength: 0)
                Image(systemName: "arrow.up.right").font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color.intel)
                    .accessibilityHidden(true)
            }
            .padding(.vertical, 4)
            .contentShape(Rectangle())
        }
        .contextMenu {
            Button {
                UIPasteboard.general.string = url.absoluteString
            } label: {
                Label("复制链接", systemImage: "doc.on.doc")
            }
        }
    }

    @MainActor private func reload(refresh: Bool = false) async {
        guard !loading else { return }
        loading = true
        failure = nil
        defer { loading = false }
        do {
            let previous = item
            var fresh = try await library.provider.detail(id, refresh: refresh || fromNotification) { record in
                guard !Task.isCancelled, previous == nil else { return }
                live = record
            }
            guard !Task.isCancelled else { return }
            if let previous { fresh.preserveSupplement(from: previous) }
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
            Section("标签") {
                TextField("多个标签用逗号分隔", text: $tags, axis: .vertical)
                    .lineLimit(1...4)
            }
            Section {
                TextEditor(text: $note).lineSpacing(4).frame(minHeight: 160)
            } header: {
                Text("备注")
            } footer: {
                Text("内容仅保存在本机，取消收藏时一并删除。")
            }
        }
        .scrollDismissesKeyboard(.interactively)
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
