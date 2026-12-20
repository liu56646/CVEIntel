import SwiftUI

extension Color {
    static let intel = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0.26, green: 0.85, blue: 0.76, alpha: 1)
            : UIColor(red: 0.0, green: 0.41, blue: 0.39, alpha: 1)
    })
}

extension Severity {
    var tint: Color {
        switch self {
        case .critical: return .red
        case .high: return .orange
        case .medium: return .indigo
        case .low: return .intel
        case .none, .unknown: return .secondary
        }
    }
}

extension CVE {
    var scoreText: String { cvss?.formatted(.number.precision(.fractionLength(1))) ?? "—" }
    var probabilityText: String {
        guard let epss else { return "—" }
        if epss > 0, epss < 0.0001 { return "<0.01%" }
        return epss.formatted(.percent.precision(.fractionLength(0...2)))
    }
}

struct SeverityBadge: View {
    let severity: Severity
    var score: String? = nil

    var body: some View {
        HStack(spacing: 4) {
            Text(severity.title)
            if let score { Text(score).monospacedDigit() }
        }
        .font(.caption.weight(.semibold))
        .foregroundStyle(severity.tint)
        .padding(.vertical, 4).padding(.horizontal, 8)
        .background(severity.tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 7))
        .fixedSize()
    }
}

struct CVERow: View {
    @Environment(Library.self) private var library
    let item: CVE
    var metadata: String = ""

    var body: some View {
        let isRead = library.read.contains(item.id)
        VStack(alignment: .leading, spacing: 8) {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) { number.fixedSize(); Spacer(minLength: 0); badge }
                VStack(alignment: .leading, spacing: 6) { number; badge }
            }
            if library.stored[item.id]?.withdrawn == true {
                Label("已撤回 · 历史快照", systemImage: "exclamationmark.triangle")
                    .font(.caption).foregroundStyle(.orange)
            }
            Text(item.title.isEmpty ? item.summary : item.title)
                .font(.subheadline)
                .foregroundStyle(isRead ? Color.secondary : .primary)
                .lineLimit(3)
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) { source.fixedSize(); Spacer(minLength: 0); signals.fixedSize() }
                VStack(alignment: .leading, spacing: 4) { source; signals }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            if !metadata.isEmpty {
                Label(metadata, systemImage: "tag")
                    .font(.caption).lineLimit(2).foregroundStyle(Color.intel)
            }
        }
        .padding(.vertical, 6)
        .accessibilityElement(children: .combine)
    }

    private var number: some View {
        HStack(spacing: 6) {
            if !library.read.contains(item.id) {
                Circle().fill(Color.intel).frame(width: 6, height: 6).accessibilityLabel("未读")
            }
            Text(item.id).font(.system(.subheadline, design: .monospaced, weight: .semibold))
            if library.isFavorite(item.id) {
                Image(systemName: "bookmark.fill").font(.caption2).foregroundStyle(Color.intel)
                    .accessibilityLabel("已收藏")
            }
        }
    }

    private var badge: some View {
        SeverityBadge(severity: Severity(item.severity), score: item.cvss == nil ? nil : item.scoreText)
    }

    private var source: some View {
        HStack(spacing: 6) {
            Text(item.cna.isEmpty ? "NVD" : item.cna).lineLimit(1)
            if let date = item.published {
                Text("·")
                Text(date, format: .dateTime.month().day())
            }
        }
    }

    private var signals: some View {
        HStack(spacing: 8) {
            if item.kev == true {
                Label("KEV", systemImage: "bolt.fill").foregroundStyle(.red).fontWeight(.semibold)
            } else if item.kev == nil {
                Text("KEV —")
            }
            Text("EPSS \(item.probabilityText)").monospacedDigit()
        }
    }
}

struct CVELink: View {
    @Environment(Library.self) private var library
    let item: CVE
    var metadata: String = ""

    var body: some View {
        let saved = library.isFavorite(item.id)
        NavigationLink {
            DetailView(id: item.id, seed: item)
        } label: { CVERow(item: item, metadata: metadata) }
        .swipeActions(edge: .trailing, allowsFullSwipe: !saved) {
            Button {
                library.toggleFavorite(item)
            } label: {
                Label(saved ? "取消收藏" : "收藏", systemImage: saved ? "bookmark.slash" : "bookmark.fill")
            }
            .tint(saved ? Color.red : Color.intel)
        }
    }
}

struct FollowButton: View {
    @Environment(Library.self) private var library
    let shortName: String
    var name = ""

    var body: some View {
        let following = library.follows[shortName] != nil
        Button {
            library.toggleFollow(shortName, name: name)
        } label: {
            Label(following ? "已关注" : "关注", systemImage: following ? "checkmark" : "plus")
                .font(.subheadline.weight(.medium))
                .fixedSize()
        }
        .buttonStyle(.bordered)
        .buttonBorderShape(.capsule)
        .tint(following ? Color.secondary : Color.intel)
        .accessibilityLabel("\(following ? "取消关注" : "关注") \(shortName)")
    }
}

struct RetryRow: View {
    let message: String
    let retry: () -> Void
    var body: some View {
        HStack {
            Text(message).font(.footnote).foregroundStyle(.secondary)
            Spacer()
            Button("重试", action: retry).buttonStyle(.bordered).fixedSize()
        }
    }
}
