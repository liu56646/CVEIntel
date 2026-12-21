import SwiftUI

struct SourceView: View {
    @Environment(Library.self) private var library
    @State private var checking = false
    @State private var result: [IntelSource: ProbeResult] = [:]
    @State private var checkedAt: Date?

    private struct ProbeResult: Sendable {
        let message: String
        let elapsed: TimeInterval
        let success: Bool
    }

    var body: some View {
        Form {
            Section {
                Picker("CVE 详情首选", selection: Binding(get: {
                    library.settings.preferCVEServices
                }, set: { preference in
                    library.settings.preferCVEServices = preference
                    if library.save() {
                        Task { await library.provider.preferCVEServices(preference) }
                    }
                })) {
                    Text("cvelistV5").tag(false)
                    Text("CVE Services").tag(true)
                }
                .disabled(checking)
            } footer: {
                Text("首选详情源不可用时自动尝试备用源。首页先显示 cve.now 摘要，再核对 CVE 记录。CNA 目录优先使用 jsDelivr 镜像。")
            }
            Section {
                ForEach(IntelSource.allCases, id: \.self) { source in
                    probeRow(source)
                }
                Button { Task { await check() } } label: {
                    Label(checking ? "检查中 · \(result.count)/\(IntelSource.allCases.count)" : "检查数据源",
                          systemImage: "arrow.triangle.2.circlepath")
                        .frame(maxWidth: .infinity)
                }
                .disabled(checking)
            } header: {
                Text("数据源响应")
            } footer: {
                Text("各项独立检查，耗时包含备用源重试。使用公开样本 CVE-2024-3094 和 NVD 关键词 xz。KEV 可能使用一小时内的内存缓存。")
                if let checkedAt { Text("上次检查 \(checkedAt.formatted())") }
            }
        }
        .navigationTitle("数据源")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func probeRow(_ source: IntelSource) -> some View {
        let entry = result[source]
        return HStack(spacing: 12) {
            if let entry {
                Image(systemName: entry.success ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                    .foregroundStyle(entry.success ? Color.intel : .orange)
                    .accessibilityLabel(entry.success ? "可用" : "检查失败")
            } else if checking {
                ProgressView().controlSize(.small)
            } else {
                Image(systemName: "circle.dashed").foregroundStyle(.secondary)
            }
            VStack(alignment: .leading, spacing: 3) {
                Text(source.rawValue).font(.body.weight(.medium))
                Text(entry?.message ?? (checking ? "正在连接" : "未检查"))
                    .font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if let entry {
                Text(entry.elapsed.formatted(.number.precision(.fractionLength(2))) + " 秒")
                    .font(.footnote.monospacedDigit()).foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
    }

    @MainActor private func check() async {
        guard !checking else { return }
        checking = true
        result.removeAll()
        defer { checking = false; checkedAt = Date() }
        let provider = library.provider
        await withTaskGroup(of: (IntelSource, ProbeResult).self) { group in
            for source in IntelSource.allCases {
                group.addTask {
                    let start = ContinuousClock.now
                    let message: String
                    let success: Bool
                    do {
                        message = try await provider.check(source)
                        success = true
                    } catch {
                        message = error.localizedDescription
                        success = false
                    }
                    let duration = start.duration(to: .now).components
                    let elapsed = Double(duration.seconds) + Double(duration.attoseconds) / 1e18
                    return (source, ProbeResult(message: message, elapsed: elapsed, success: success))
                }
            }
            for await (source, value) in group { result[source] = value }
        }
    }
}

struct LegalView: View {
    var body: some View {
        List {
            Section("使用说明与免责声明") {
                Text("本应用用于个人防御性安全情报查阅，仅展示公开记录与参考链接，不执行 PoC 或扫描。")
                Text("公开数据可能延迟、缺失、变更或被撤回。风险评分仅供参考，请结合资产版本和厂商公告判断。不要在未获授权的系统上进行测试。")
                Text("远程提醒受设备网络、系统通知权限、专注模式及上游服务影响，不能保证每条送达。")
            }
            Section("本机资料") {
                Text("无需账号。收藏、标签、备注、阅读记录、通知历史和设置保存在本机。仅为收藏和点开的通知保留详情快照。没有广告或跟踪 SDK。")
                Text("在线浏览与查找会向相应公开数据源发送请求，包括 CVE 编号、关键词和网络地址。输入关键词时先查本机，提交后才发起在线搜索。外部链接由系统打开，适用目标网站的隐私规则。")
            }
            Section("监控服务") {
                Text("启用后，设备令牌、关注的 CNA、通知条件及静默时区会通过 HTTPS 发送给你配置的 Worker。服务器保存订阅、处理进度和去重回执，通过 APNs 发送可见通知。通知预览可能出现在锁屏上。")
                Text("关闭并同步成功后，Worker 清空设备令牌与关注列表。卸载前请先完成这一步。收藏、标签和备注不会上传给 Worker。")
            }
            Section("数据来源") {
                Text("CVE™ © The MITRE Corporation\nCVE Program · cvelistV5 / CVE Services\nNIST NVD · CISA KEV · FIRST EPSS SIG\nEPSS 评分由 Empirical Security 生成。")
                Text("This product uses data from the NVD API but is not endorsed or certified by the NVD.")
                Link("CVE 使用条款", destination: URL(string: "https://www.cve.org/Legal/TermsOfUse")!)
                Link("FIRST EPSS", destination: URL(string: "https://www.first.org/epss/")!)
                Link("CISA KEV", destination: URL(string: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog")!)
            }
        }
        .font(.subheadline)
        .navigationTitle("隐私与免责声明")
        .navigationBarTitleDisplayMode(.inline)
    }
}
