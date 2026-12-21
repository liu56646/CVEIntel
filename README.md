# CVE 速览

[![CI](https://github.com/liu56646/CVEIntel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/liu56646/CVEIntel/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

自用、免账号的 iOS 漏洞情报应用。客户端使用 SwiftUI 与 SwiftData。浏览、搜索、收藏和本地关注可直接运行。只有远程提醒需要部署 [Cloudflare 监控服务](worker/README.md)。

<img src="docs/simulator.png" width="310" alt="iPhone 模拟器中的实时情报列表">

## 在 Mac 上运行

1. 用 Xcode 16 或更高版本打开 [ios/CVEIntel.xcodeproj](ios/CVEIntel.xcodeproj)，选择 **CVEIntel** Scheme 和 iOS 17 或更新的 iPhone 模拟器。工程不依赖第三方 iOS 包。[ios/Package.swift](ios/Package.swift) 仅供测试核心模块。
2. 按 ⌘R。首次启动会从公开源拉取列表。可以先在搜索页提交 `CVE-2024-3094`，再用 `XZ Utils` 或 `CWE-79` 验证在线搜索。若网络环境限制访问，进入 **设置 → 数据源与连接检查** 查看实际查询结果或切换详情首选源。
3. 在详情页点书签，添加标签和备注。关闭网络并重新打开应用，从收藏页进入同一条记录。资料和快照时间应立即可见，网络错误不影响离线阅读。
4. 在 **CNA → 全部 CNA** 中按名称搜索并关注。切换到 **已关注** 核对。关注会区分短名的大小写，例如 `Snow` 与 `SNOW`。
5. 如需真机推送，在 Xcode 的 Signing & Capabilities 中选择开发团队，将示例 Bundle ID `com.example.CVEIntel` 换成自己的 App ID，并确认开启 Push Notifications。按 [Worker 部署说明](worker/README.md) 配置完全相同的 `APNS_TOPIC` 和对应的沙盒或生产环境。

### 用个人团队安装到 iPhone

如果 Xcode 只配置了 Personal Team，可用下面的命令构建个人版。脚本使用单独的临时工程，移除推送权限，签名并安装到已配对、已开启开发者模式的 iPhone。原工程的 APNs 配置保持不变。个人版可浏览、搜索、收藏和本地关注，无法接收远程提醒。

```sh
xcrun devicectl list devices
bash checks/personal.sh TEAM_ID DEVICE_ID BUNDLE_ID
```

把三个参数换成自己的开发团队 ID、设备标识和唯一的 Bundle ID。首次打开时，如果 iOS 提示未信任，请在「设置 → 通用 → VPN 与设备管理」中核对并信任自己的开发者账号。个人开发签名有效期较短，到期后使用同一开发团队和 Bundle ID 重新运行脚本覆盖安装，避免先卸载造成数据丢失。

### 自动检查与构建

打开 [GitHub Actions → CI](https://github.com/liu56646/CVEIntel/actions/workflows/ci.yml)，选择 **Run workflow** 可在指定分支运行全套检查。默认勾选生成 IPA，取消勾选可只跑测试。无需配置 Apple 或 Cloudflare 密钥。

| 触发方式 | 自动检查 | 产物 |
| --- | --- | --- |
| 提交到 `main` | Swift、Worker、跨端联调、脚本及工作流检查。涉及 `ios/`、`checks/` 或工作流时再跑 iPhone 模拟器 | 运行模拟器测试并通过后生成未签名 IPA |
| 向 `main` 提交 PR | 与主分支相同的测试和路径判断 | 不打包 |
| 推送 `v*` 标签 | 全套检查，含 Xcode 和 SwiftData | 未签名 IPA |
| 手动运行 | 全套检查，含 Xcode 和 SwiftData | 可选未签名 IPA |

在运行摘要的 **Artifacts** 下载 `CVEIntel-unsigned-<提交 SHA>`，解压后在同一目录运行 `shasum -a 256 -c SHA256SUMS.txt`。构建包保留 14 天，需要本地签名才能安装。模拟器测试失败时，如生成了 `.xcresult`，可在 5 天内下载并用 Xcode 打开。工作流只做 Wrangler 部署预检，不会自动发布、安装或向 APNs 发送真实请求。

合并前查看汇总检查 **CI passed**。只有本次需要的任务都成功才会通过。分支保护可将它选为必需检查。Dependabot 每周一检查 GitHub Actions 与 Worker 的 npm 依赖，更新通过 PR 审阅，不自动合并。详见 [工作流](.github/workflows/ci.yml) 和 [依赖更新配置](.github/dependabot.yml)。

### 连接远程通知

在 **设置 → 监控服务** 中填写自己的 Worker HTTPS 根地址和随机同步密钥，保存后开启 **新漏洞通知** 并允许系统通知。密钥只用于管理这一台设备的订阅，存入 iOS 钥匙串。服务端 APNs 签名密钥只通过 Cloudflare Secret 提供。客户端每次启动时重新向系统注册，设备令牌只在内存中使用。请参照 [Apple 设备注册说明](https://developer.apple.com/documentation/usernotifications/registering-your-app-with-apns)。

- 等待设置页显示已同步。开启后会自动提交关注变更、全局和单个 CNA 的 CVSS 下限、仅 KEV、静音及静默时段。每个 Worker 仅管理一台设备，另一台使用相同密钥同步时会替换订阅。
- 关闭提醒时需联网完成同步。失败会保留待同步状态，回到前台或点同步重试。更换服务或卸载应用前，先确认已同步关闭。原服务失效时可关闭开关，再在监控服务页移除本机连接。该操作不能停止原服务。
- Cron 每 5 分钟检查一次，每轮最多处理 20 条。关注生效时间从服务端成功接收开始。仅处理 `deltaLog.json` 的新增条目，按详情的 `assignerShortName` 匹配。开启仅 KEV 后，若新记录处理时尚未收录，日后新增到 KEV 不会补发。
- Worker 使用单例 SQLite Durable Object 串行处理定时任务并持久化进度，KV 保存 APNs 接受回执。原因是 [KV 的最终一致性](https://developers.cloudflare.com/kv/concepts/how-kv-works/) 可能使并发任务读到旧状态。APNs 明确拒收的临时错误会退避重试。请求结果不明时保留去重标记以避免再次发送，存在漏报可能。
- 远程通知使用可见的 `alert`，无需应用进程在后台轮询。送达受网络、系统策略及设备设置影响，[Apple 说明了 APNs 的送达限制](https://developer.apple.com/documentation/usernotifications/sending-notification-requests-to-apns)。历史记录包含前台接收、点开，以及应用激活时仍在通知中心的提醒。此前已被清除且未交给应用的记录可能缺失。

## 功能与范围

| 页面 | 行为 |
| --- | --- |
| 情报 | 先显示近期 CVE 摘要，再补齐详情和风险指标。轻点风险分布中的等级即可筛选。支持下拉刷新、加载更多、组合筛选、排序和左滑收藏。右上角铃铛进入通知历史。 |
| 搜索 | 输入时先搜本机离线详情和首页已加载的记录。提交后按完整 CVE 编号直查，按 CWE 编号或关键词调用 NVD。筛选菜单可再按机构、厂商、产品、CWE 过滤当前结果。 |
| 详情 | 复制编号、查看多版 CVSS、描述、产品、CWE、CPE、发布方提供的修复建议和外链。可收藏或关注 CNA。缺失指标显示破折号或暂无数据，KEV 查询失败不会显示为未收录。 |
| 收藏 | SwiftData 的 SQLite 存储保留 JSON 快照、标签和备注。支持搜索、KEV 筛选与排序。取消收藏会删除标签和备注。曾从通知打开的详情保留至手动清理缓存。 |
| CNA | 目录可搜索全称和简称，已关注列表离线可用。机构页展示已加载的近期新增记录和本机匹配项，可继续分页。最近发布日期只统计已加载的新增记录。 |
| 设置 | 订阅同步状态、通知规则、跨午夜静默、时区、缓存清理、数据源切换与手动检查、隐私和免责声明。支持系统深色模式和动态字体。 |

### 加载与缓存

- 首页优先读取 [cve.now](https://cve.now/api/v1/cves?limit=100) 的最近 100 条摘要。索引不可用时，按需读取 [公开增量日志](https://github.com/CVEProject/cvelistV5/blob/main/cves/deltaLog.json) 的前部批次，最多保留 240 个新增编号，最后尝试 GitHub API。监控服务仍使用增量日志。CNA 目录优先使用 jsDelivr 镜像，原始文件和 GitHub API 作为备选。
- 每页 12 条。首页和 CNA 页共享同一内存分页快照。风险分布、筛选和排序只涵盖已加载的条目。CNA 页不提供全历史检索。刷新失败时保留上一页数据。
- 标有“待核对”的摘要可以打开，不能直接存为离线详情。客户端通过 cvelistV5 或 CVE Services 核对记录，移除已撤回的条目。部分详情源不可用时，首页只显示核对成功的记录，关键词搜索可保留 NVD 数据。
- 列表和详情共享进行中的请求。最近核对的详情和 [FIRST EPSS](https://www.first.org/epss/data) 查询结果在内存中复用 90 秒，各最多 48 条。下拉刷新详情会重新查询。CISA KEV 目录在内存缓存一小时，失败后尝试官方镜像。设置里的数据源检查会并行运行，分别显示耗时和结果。

收藏、阅读记录、备注、通知历史与偏好保存在本机。应用不内置全量 CVE 库、账号、漏洞扫描或 PoC 执行能力。在线查询会向对应公开源发送请求，包含必要的编号或搜索词。外链由系统打开，内容由第三方提供。

## 测试与验收

以下命令从项目根目录运行。Swift 核心测试支持 macOS 或带 Swift 的 Linux。Worker 需要 Node.js 22.19 或更高版本。

```sh
swift test --package-path ios
(cd worker && npm ci && npm test && npm run test:runtime && npm run check)
bash checks/contract.sh
```

跨端测试使用应用的 Swift 代码生成一次性订阅请求，在本地 workerd 中执行两轮 Cron，验证只产生一条模拟 APNs 请求和一条 KV 回执，最后回到 Swift 校验通知参数及路由。全程不需要真实凭据，也不会部署。

在装有 Xcode 的 Mac 上执行 `bash checks/ios.sh` 或在 Xcode 按 ⌘U。脚本会选择一个可用的 iPhone 模拟器，同时运行 SwiftData 测试。可传入具体的模拟器 UDID。

在 Mac 上运行 `bash checks/ipa.sh dist` 可以复现 CI 的 Release 打包。脚本会核对 arm64 架构、真机平台、应用资源及签名状态，再把 IPA 和 SHA-256 校验文件写入 `dist/`。

### 验证通知点击和缓存

在 Debug 模拟器上运行应用，进入 **设置 → 请求模拟器通知权限**，授权后回到主屏幕。若改了 Bundle ID，请同步替换命令中的值。

```sh
xcrun simctl push booted com.example.CVEIntel examples/CVE-2024-3094.apns
```

点开通知应直接进入对应详情。等待详情加载完成，再断网并从通知历史重新打开，检查离线快照。重复注入相同样例后，应用内历史应只保留一条。模拟器注入仅检查客户端接收、路由和缓存，不能替代 APNs 送达验证。

### 真机核对

- 在 iPhone 上完成签名安装、通知授权和订阅同步。确认 App ID、Worker topic、开发或分发环境一致。
- 在网络正常时，分别验证应用在前台、后台和进程未运行时的可见提醒。使用真实新发布且满足条件的 CVE 核对 Worker 日志、系统通知、点击跳转、缓存及后续定时轮次的去重。
- 验证取消关注、静音、静默时段、通知关闭与离线后重试。清理通知缓存后，其他收藏内容应仍可阅读。

## 数据署名

CVE™ © The MITRE Corporation，参见 [CVE 使用条款](https://www.cve.org/Legal/TermsOfUse)。另使用 [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)、[NIST NVD](https://nvd.nist.gov/developers/vulnerabilities) 与 FIRST EPSS SIG 数据。EPSS 评分由 Empirical Security 生成。

This product uses data from the NVD API but is not endorsed or certified by the NVD.

## 参与贡献

欢迎通过 [Issues](https://github.com/liu56646/CVEIntel/issues) 报告问题或提出建议。提交 PR 前，请按[测试与验收](#测试与验收)运行相关检查，说明改动和复现步骤。请使用模拟数据，避免将设备令牌、同步密钥、签名证书或真实服务地址写入代码、日志和截图。

## 开源许可

Copyright 2026 liu56646。项目原创代码和资源采用 [Apache License 2.0](LICENSE)，署名信息见 [NOTICE](NOTICE)。第三方依赖、外部漏洞记录和评分各自适用原有的许可与使用条款。
