# CVEIntel 通知服务

这个 Worker 只接受一台设备的订阅。App 把 APNs 设备令牌和关注条件同步到 Worker，Cron 每 5 分钟检查 [cvelistV5 增量日志](https://github.com/CVEProject/cvelistV5/blob/main/cves/deltaLog.json)。命中时由服务端发出可见的 APNs 提醒。浏览、收藏和本地缓存都无需部署 Worker。

## 本地验证

在本目录使用 Node.js 22.19 以上版本。以下命令不会部署服务，也无需 Apple 凭据。

```sh
npm ci
npm test
npm run test:runtime
npm run check
```

- `npm test` 使用合成 CVE 和临时 P-256 密钥，覆盖认证、分页、关注生效时间、规则、静默、去重、退避及 JWT 签名验证。
- `npm run test:runtime` 在本地 workerd 中运行真实 Worker、Durable Object 和 KV，以内存中的模拟服务替代网络。一次 PUT、两次 Cron 应只产生一次 APNs 请求和一条 KV 回执。
- `npm run check` 用 Wrangler 做部署预检。通过预检并不代表 Apple 已接收推送。

## 首次部署

1. 用启用了 Push Notifications 的 Apple App ID 为 iOS 工程签名。在 Apple Developer 创建该 App 可用的 APNs 签名密钥，记录 Team ID、Key ID，将下载的 `.p8` 保存在工程目录外。它只供服务端签名，切勿放进 iOS 资源、版本库或日志。
2. 在本目录执行下面两条命令，登录准备部署的 Cloudflare 账号，并新建一个独立的 KV 命名空间。

```sh
npx wrangler login
npx wrangler kv namespace create PUSHED --no-update-config
```

3. 编辑 [wrangler.toml](wrangler.toml)，将 `PUSHED` 的全零 `id` 替换为上一步输出的命名空间 ID。将 `APNS_TOPIC` 改为实际的 iOS Bundle ID。Xcode Development 签名使用 `APNS_ENVIRONMENT = "sandbox"`，TestFlight 或正式分发使用 `"production"`。如要并行使用开发与分发版本，请分别指定不同的 Worker 名、KV 和同步密钥。
4. 先部署服务，再依次录入 Secrets。未配置有效 `SYNC_SECRET` 时，服务拒绝所有订阅写入。如已存在同名 Worker，请先在配置中换用专属名称。

```sh
npm run deploy
npx wrangler secret put APNS_TEAM_ID
npx wrangler secret put APNS_KEY_ID
```

5. 将 `.p8` 的完整 PEM 内容通过标准输入交给 Wrangler。以下两种写法任选对应的终端，先替换文件路径。

```sh
# macOS / Linux
npx wrangler secret put APNS_PRIVATE_KEY < "$HOME/Keys/AuthKey_XXXXXXXXXX.p8"
```

```powershell
# PowerShell
Get-Content -Raw -LiteralPath "$HOME/Keys/AuthKey_XXXXXXXXXX.p8" | npx.cmd wrangler secret put APNS_PRIVATE_KEY
```

6. 用密码管理器单独生成 32 字节随机数的十六进制表示，将其保存为同步密钥。执行 `npx wrangler secret put SYNC_SECRET`，在隐藏输入提示中粘贴同一个值。持有此值即可覆盖设备订阅，请勿放进 URL 或源码。
7. 在 iOS 设置中填入部署输出的 HTTPS 根地址与同步密钥，开启提醒并授权通知，关注 CNA。根地址只含主机名，例如 `https://cveintel-monitor.example.workers.dev`。App 会自动附加接口路径。

## 订阅协议

`PUT /v1/subscription` 接收 HTTPS 请求，设置 `Authorization: Bearer <同步密钥>`、`Content-Type: application/json`。每次调用完整替换订阅。成功返回 204，鉴权失败返回 401，字段或请求体错误返回 400。服务不开放订阅读取或手动触发接口。

```json
{
  "deviceToken": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "enabled": true,
  "cnas": ["Snow", "SNOW"],
  "minimumScore": 4,
  "kevOnly": false,
  "quiet": { "start": 1320, "end": 420, "timeZone": "Asia/Shanghai" },
  "rules": [
    { "cna": "Snow", "minimumScore": 7, "kevOnly": true, "muted": false }
  ]
}
```

- 必填项为 `deviceToken`、`enabled`、`cnas`。关闭时发送 `{"deviceToken":"","enabled":false,"cnas":[]}` 即可清除服务端当前的令牌和关注条件。已提交给 APNs 的提醒仍可能送达。
- 同步密钥为 32–256 个不含空格的可打印 ASCII 字符。JSON 最多 96 KiB，最多 1024 个 CNA 及 1024 条规则。每个短名为 1–128 个 UTF-16 单元，不含控制字符，去掉两端空白后区分大小写。比如 `Snow` 和 `SNOW` 是不同的机构。
- `minimumScore` 可取 0、4、7、9。0 包含未评分记录。优先使用 CNA 评分，再看 ADP。同一来源依次选 CVSS 4.0、3.1、3.0、2.0。使用实际基础分数过滤。
- 每个已关注 CNA 最多一条 `rules` 规则。全局与单个 CNA 阈值取较高者，任一 `kevOnly` 为真即要求进入 KEV，`muted` 为真直接跳过。省略可选字段默认不过滤。
- 仅在处理新 CVE 时检查 [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)。主源不可用时尝试 [CISA 官方镜像](https://github.com/cisagov/kev-data)，两者均失败则退避重试。**日后才被列入 KEV 的记录不会补发。**
- `quiet` 使用 IANA 时区和从本地午夜起算的分钟数，范围 0–1439。含开始、不含结束，可跨午夜，起止相同表示关闭。静默时暂停消费，结束后继续处理。按 CNA 静音会直接略过该机构的提醒。

## 运行与隐私

订阅成功时以服务端时间记录每个 CNA 的关注起点。首次关注、重新关注、重新启用都不会补推此前发布的历史记录。重复同步或更新设备令牌会保留仍在关注的 CNA 的起点。

Worker 按时间倒序流式读取增量日志，遇到游标即停止。在尚未处理的批次中先处理最旧的条目。只取 `new` 列表，根据合法的 CVE ID 自行构造详情 URL，检查 `state == PUBLISHED`、`datePublished` 和 `assignerShortName`。每次 Cron 最多处理 20 条，包含到期的重试，详情同时最多 4 个请求。突发批次从上次位置继续处理。长期停机超出上游日志覆盖范围可能漏报。

[Workers KV 采用最终一致性](https://developers.cloudflare.com/kv/concepts/how-kv-works/)，并发检查可能读到旧值。配置因此增加一个 SQLite Durable Object，所有订阅写入和定时调用都经过同一实例。它阻止重叠检查，持久化设备令牌、关注条件、游标、待重试项、短期 APNs 签名令牌和每个已发送 CVE 的状态。KV 另存 APNs 接收的 CVE 编号、时间和状态，作为去重备份。服务端不保存收藏、备注、阅读历史或完整的 CVE 库。更换服务前请先在旧服务关闭并同步，卸载 App 本身不会删除服务器数据。

- 向 APNs 提交前先写入状态，提交时将 CVE ID 作为 `apns-collapse-id`。收到 200 才记为已接受。网络超时或中途退出导致结果未知时保留 `uncertain`，不自动重发，优先避免重复提醒，可能漏发。
- 详情或 KEV 读取失败从 5 分钟开始退避。APNs 明确返回 429 或 5xx 时从 20 分钟开始退避。延迟逐次翻倍，每条最多重试 4 次，队列上限 128 条。设备令牌失效后清除当前订阅，需由 App 重新注册并同步。参见 [Apple 的错误处理建议](https://developer.apple.com/documentation/usernotifications/handling-notification-responses-from-apns)。
- 设备令牌随请求发往 Apple，通知带有 CVE 编号、CNA、严重性、摘要和 `cveintel://cve/CVE-…` 路由，摘要可能出现在锁屏。通过 [Cloudflare Secrets](https://developers.cloudflare.com/workers/configuration/secrets/) 保管签名密钥和同步密钥。

## 真机验收

打开 `npx wrangler tail`，在真机上完成同步，确认 PUT 成功。选择一个近期活跃的 CNA，关闭筛选和静默，等该 CNA 在同步后发布新 CVE。让 App 退出前台并测试进程未运行时的系统提醒。点击通知应直达同一编号的详情，打开后断网仍可查看缓存。再等一次 Cron，确认没有重复提醒。

服务提交 [Apple 要求的 HTTP/2 APNs 请求](https://developer.apple.com/documentation/usernotifications/sending-notification-requests-to-apns)，生产 Worker 使用 Cloudflare 代理协商上游协议，代码无法指定 HTTP 版本。[本地 workerd 的协议支持与线上不同](https://github.com/cloudflare/workerd/issues/4841)，本地模拟成功不能替代线上沙盒和真机测试。APNs 接受请求也不保证设备一定收到通知。

如未送达，先核对设备的通知权限、专注模式、订阅条件及静默时区，再检查部署日志。出现 `BadDeviceToken` 或 `DeviceTokenNotForTopic` 时核对签名环境和 Bundle ID，修正后重新同步。出现 `InvalidProviderToken` 时核对 Team ID、Key ID、密钥内容和授权范围。
