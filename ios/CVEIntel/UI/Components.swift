import SwiftUI

extension Color {
    static func ink(light: UInt32, dark: UInt32) -> Color {
        Color(uiColor: UIColor { traits in
            let rgb = traits.userInterfaceStyle == .dark ? dark : light
            return UIColor(red: CGFloat(rgb >> 16) / 255, green: CGFloat(rgb >> 8 & 255) / 255,
                           blue: CGFloat(rgb & 255) / 255, alpha: 1)
        })
    }

    static let intel = Color.ink(light: 0x006963, dark: 0x50DAC4)
}

extension Severity {
    var tint: Color {
        switch self {
        case .critical: return .ink(light: 0xB61D42, dark: 0xFF8EA2)
        case .high: return .ink(light: 0xA6450B, dark: 0xFFB36F)
        case .medium: return .ink(light: 0x5242B1, dark: 0xB8AEFF)
        case .low: return .intel
        case .none, .unknown: return .ink(light: 0x515F70, dark: 0xC4CCDA)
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
        .font(.system(.caption, design: .rounded, weight: .bold))
        .foregroundStyle(severity.tint)
        .padding(.vertical, 4).padding(.horizontal, 8)
        .background(severity.tint.opacity(0.10), in: RoundedRectangle(cornerRadius: 7, style: .continuous))
        .fixedSize()
        .accessibilityElement(children: .combine)
    }
}

struct CVERow: View {
    @Environment(Library.self) private var library
    let item: CVE
    var metadata: String = ""
    var provisional = false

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
            Text([item.title, item.summary, item.products.first ?? ""].first { !$0.isEmpty } ?? "待补充描述")
                .font(.subheadline)
                .foregroundStyle(isRead ? Color.secondary : .primary)
                .lineSpacing(2)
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
        .padding(.vertical, 8)
        .accessibilityElement(children: .combine)
    }

    private var number: some View {
        HStack(spacing: 6) {
            let read = library.read.contains(item.id)
            Circle().fill(read ? Color.clear : Color.intel).frame(width: 6, height: 6)
                .accessibilityLabel(read ? "已读" : "未读")
            Text(item.id).font(.system(.subheadline, design: .monospaced, weight: .bold))
                .foregroundStyle(read ? Color.secondary : .primary)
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
            if provisional {
                Label("待核对", systemImage: "clock").foregroundStyle(Color.intel)
            } else {
                Text(item.cna.isEmpty ? "未标注 CNA" : item.cna).fontWeight(.medium).lineLimit(1)
            }
            if let date = item.published {
                Text("·")
                if Calendar.current.isDateInToday(date) {
                    Text(date, style: .time)
                } else {
                    Text(date, format: .dateTime.month().day())
                }
            }
        }
    }

    private var signals: some View {
        HStack(spacing: 8) {
            if item.kev == true {
                Label("KEV", systemImage: "bolt.fill").foregroundStyle(Severity.critical.tint).fontWeight(.semibold)
            }
            if item.epss != nil {
                Text("EPSS \(item.probabilityText)").monospacedDigit()
            } else if let cwe = item.cwes.first {
                Text(cwe).monospacedDigit()
            }
        }
    }
}

// Value navigation keeps the detail open when a filter removes its source
// row, for example after marking an unread item as read.
struct CVEDestination: Hashable {
    let item: CVE
    let provisional: Bool

    @MainActor var detail: some View {
        DetailView(id: item.id, seed: provisional ? nil : item, preview: provisional ? item : nil)
    }
}

struct CVELink: View {
    @Environment(Library.self) private var library
    let item: CVE
    var metadata: String = ""
    var provisional = false

    var body: some View {
        let saved = library.isFavorite(item.id)
        NavigationLink(value: CVEDestination(item: item, provisional: provisional)) {
            CVERow(item: item, metadata: metadata, provisional: provisional)
        }
        .swipeActions(edge: .trailing, allowsFullSwipe: !saved) {
            if !provisional {
                Button {
                    library.toggleFavorite(item)
                } label: {
                    Label(saved ? "取消收藏" : "收藏", systemImage: saved ? "bookmark.slash" : "bookmark.fill")
                }
                .tint(saved ? Color.red : Color.intel)
            }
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
