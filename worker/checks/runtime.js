// Exercise the Worker, Durable Object and KV inside workerd. No credentials,
// Apple requests or Cloudflare account are needed.
import assert from "node:assert/strict";
import { convertV4MiniflareOptions, Miniflare, Response } from "miniflare";
import { deltaURL } from "../src/feed.js";
import { json } from "node:stream/consumers";

const swift = process.argv.includes("--swift") ? await json(process.stdin) : null;
const secret = swift ? new Headers(swift.headers).get("Authorization").slice(7) : crypto.randomUUID();
const keys = await crypto.subtle.generateKey(
  { name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"],
);
const der = await crypto.subtle.exportKey("pkcs8", keys.privateKey);
const token = "aa".repeat(32);
const cveId = "CVE-2026-12345";
let published;
const delivered = [];
const mf = new Miniflare(convertV4MiniflareOptions({
  cf: false,
  modules: ["index", "monitor", "feed", "apns", "policy"].map(name => ({
    type: "ESModule", path: "src/" + name + ".js",
  })),
  compatibilityDate: "2026-04-01",
  kvNamespaces: ["PUSHED"],
  durableObjects: { MONITOR: { className: "Monitor", useSQLite: true } },
  bindings: {
    SYNC_SECRET: secret,
    APNS_KEY_ID: "key", APNS_TEAM_ID: "team", APNS_ENVIRONMENT: "production",
    APNS_TOPIC: "example.cve", APNS_PRIVATE_KEY: Buffer.from(der).toString("base64"),
  },
  outboundService: async request => {
    if (request.url === deltaURL) {
      // Baseline is set by PUT, so create the stable fixture after the subscription.
      published ??= new Date(Date.now() + 1000).toISOString();
      return Response.json([{ fetchTime: published, new: [{ cveId }] }]);
    }
    if (request.url.endsWith("/2026/12xxx/" + cveId + ".json")) {
      return Response.json({
        cveMetadata: { cveId, datePublished: published, state: "PUBLISHED", assignerShortName: "example" },
        containers: { cna: { title: "Runtime check", metrics: [{ cvssV3_1: { baseScore: 7.6 } }] } },
      });
    }
    assert.equal(request.url, "https://api.push.apple.com/3/device/" + token);
    delivered.push(await request.json());
    return new Response(null);
  },
}));
try {
  const response = await mf.dispatchFetch(swift?.url ?? "https://worker.example/v1/subscription", {
    method: swift?.method ?? "PUT",
    headers: swift?.headers ?? { "Content-Type": "application/json", Authorization: "Bearer " + secret },
    body: JSON.stringify(swift?.body ?? { deviceToken: token, enabled: true, cnas: ["example"],
      quiet: { start: 0, end: 0, timeZone: "Asia/Shanghai" } }),
  });
  assert.equal(response.status, 204);
  const worker = await mf.getWorker();
  await worker.scheduled({ cron: "*/5 * * * *" });
  await worker.scheduled({ cron: "*/5 * * * *" });
  assert.equal(delivered.length, 1);
  assert.equal(delivered[0].cveId, cveId);
  assert.equal(delivered[0].aps.alert.body, "Runtime check");
  if (swift) console.log("CVEINTEL_RESULT=" + JSON.stringify(delivered[0]));
  const kv = await mf.getKVNamespace("PUSHED");
  assert.equal(JSON.parse(await kv.get("pushed:" + cveId)).status, "accepted");
  console.log("workerd subscription → Cron × 2 → one mock APNs delivery → KV receipt passed");
} finally {
  await mf.dispose();
}
