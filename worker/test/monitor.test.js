import test from "node:test";
import assert from "node:assert/strict";
import worker, { Monitor } from "../src/index.js";
import { deltaURL, readDelta } from "../src/feed.js";
import { isQuiet } from "../src/policy.js";

const start = Date.parse("2026-02-01T00:00:00Z");
const iso = offset => new Date(start + offset).toISOString();
const id = n => "CVE-2026-" + String(n).padStart(4, "0");
const subscription = { deviceToken: "ab".repeat(32), cnas: ["Acme"], enabled: true };
const batch = (offset, ...ids) => ({
  fetchTime: iso(offset), new: ids.map(n => ({ cveId: id(n), githubLink: "https://invalid.example/" })),
  updated: [{ cveId: id(999) }], error: [],
});
const record = (n, cna = "Acme", offset = 1, state = "PUBLISHED") => ({
  cveMetadata: { cveId: id(n), datePublished: iso(offset), assignerShortName: cna, state },
  containers: {
    cna: { descriptions: [{ lang: "zh-CN", value: "漏洞摘要".repeat(200) }] },
    adp: [{ metrics: [{ cvssV3_1: { baseScore: 9.8 } }] }],
  },
});

async function setup(t) {
  const state = new Map(), kv = new Map();
  const storage = {
    async get(key) { return structuredClone(state.get(key)); },
    async put(key, value) { state.set(key, structuredClone(value)); },
    async delete(key) { state.delete(key); },
  };
  const keys = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"],
  );
  const bytes = await crypto.subtle.exportKey("pkcs8", keys.privateKey);
  const env = {
    SYNC_SECRET: crypto.randomUUID(),
    APNS_KEY_ID: "key", APNS_TEAM_ID: "team",
    APNS_PRIVATE_KEY: "-----BEGIN PRIVATE KEY-----\n" + Buffer.from(bytes).toString("base64") +
      "\n-----END PRIVATE KEY-----\n",
    APNS_ENVIRONMENT: "sandbox", APNS_TOPIC: "example.cve",
    PUSHED: { async get(key) { return kv.get(key); }, async put(key, value) { kv.set(key, value); } },
    MONITOR: {
      idFromName(name) { return name; },
      get() { return { fetch(url, init) { return object.fetch(new Request(url, init)); } }; },
    },
  };
  const object = new Monitor({ storage }, env);
  const ctx = {
    env, state, kv, keys, now: start, pushes: [], feed: [batch(-10)], records: {}, reads: [], catalogReads: [],
    run: () => worker.scheduled({}, env),
    async put(input = subscription, secret = env.SYNC_SECRET) {
      const request = new Request("https://example.com/v1/subscription", {
        method: "PUT", headers: { "content-type": "application/json", authorization: "Bearer " + secret },
        body: JSON.stringify(input),
      });
      return (await worker.fetch(request, env)).status;
    },
  };
  t.mock.method(Date, "now", () => ctx.now);
  t.mock.method(globalThis, "fetch", async (url, init) => {
    if (url === deltaURL) return Response.json(ctx.feed);
    if (url.endsWith("known_exploited_vulnerabilities.json")) {
      ctx.catalogReads.push(url);
      if (ctx.catalogError) return new Response(null, { status: 503 });
      return Response.json({ count: 1, vulnerabilities: [{ cveID: id(1) }] });
    }
    if (url.startsWith("https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/")) {
      ctx.reads.push(url);
      const n = Number(url.match(/CVE-2026-(\d+).json$/)[1]);
      const item = ctx.records[n];
      if (typeof item === "function") return item();
      return Response.json(item || record(n));
    }
    ctx.pushes.push({ url, ...init });
    return ctx.reply?.() || new Response(null);
  });
  return ctx;
}

test("subscription requires authentication, validates input and discards disabled tokens", async t => {
  const ctx = await setup(t);
  assert.equal(await ctx.put(subscription, "wrong"), 401);
  assert.equal(await ctx.put({ ...subscription, deviceToken: "" }), 400);
  assert.equal(await ctx.put({ ...subscription, cnas: ["\0"] }), 400);
  assert.equal(await ctx.put({ ...subscription, cnas: ["x".repeat(100_000)] }), 400);
  assert.equal(ctx.state.size, 0);
  assert.equal(await ctx.put({ ...subscription, cnas: ["Acme", " Acme ", "@huntr_ai"] }), 204);
  assert.deepEqual(ctx.state.get("subscription").follows, [["Acme", start], ["@huntr_ai", start]]);
  assert.equal(await ctx.put({ ...subscription, enabled: false }), 204);
  assert.deepEqual(ctx.state.get("subscription"), { deviceToken: "", follows: [] });
  ctx.feed = [batch(15, 1)];
  await ctx.run();
  assert.equal(ctx.reads.length, 0);
});

test("chunk boundaries, quoted braces, a large batch and cursor continuation", async () => {
  const feed = [batch(50, 5, 6), batch(40, 1, 2, 3, 4), batch(-1, 9)];
  feed[0].error = ['中文 {\\}"', "}"];
  function stream() {
    return new ReadableStream({
      start(controller) {
        for (const b of Buffer.from(JSON.stringify(feed))) controller.enqueue(Uint8Array.of(b));
        controller.close();
      },
    });
  }
  let cursor = { time: start, index: 0 };
  for (const expected of [[1, 2], [3, 4], [5, 6], []]) {
    const page = await readDelta(stream(), cursor, 2);
    assert.deepEqual(page.jobs.map(job => job.id), expected.map(id));
    cursor = page.cursor;
  }
  await assert.rejects(readDelta(new Response('[{"fetchTime":').body, cursor, 1), /Incomplete/);
});

test("only new published matches are sent, valid ES256 JWT and iOS alert, durable dedup", async t => {
  const ctx = await setup(t);
  await ctx.put();
  ctx.now += 1000;
  ctx.feed = [batch(20, 1, 2, 3, 4, 1), batch(-1, 5)];
  ctx.records = { 2: record(2, "other"), 3: record(3, "Acme", -500), 4: record(4, "Acme", 1, "REJECTED") };
  await Promise.all([ctx.run(), ctx.run()]);
  assert.equal(ctx.reads.length, 4);
  assert.match(ctx.reads[0], /\/0xxx\/CVE-2026-0001\.json$/);
  assert.equal(ctx.pushes.length, 1);
  const { url, method, headers, body } = ctx.pushes[0];
  assert.equal(url, "https://api.sandbox.push.apple.com/3/device/" + subscription.deviceToken);
  assert.equal(method, "POST");
  assert.equal(headers["apns-topic"], ctx.env.APNS_TOPIC);
  assert.equal(headers["apns-push-type"], "alert");
  assert.equal(headers["apns-collapse-id"], id(1));
  assert.ok(Buffer.byteLength(body) <= 4096);
  const message = JSON.parse(body);
  assert.equal(message.cveId, id(1));
  assert.equal(message.cna, "Acme");
  assert.equal(message.severity, "CRITICAL");
  assert.equal(message.route, "cveintel://cve/" + id(1));
  assert.ok(message.aps.alert.body.startsWith("漏洞摘要"));
  assert.equal(message.summary, message.aps.alert.body);
  const [head, claims, signature] = headers.authorization.slice(7).split(".");
  assert.deepEqual(JSON.parse(Buffer.from(head, "base64url")), { alg: "ES256", kid: "key" });
  assert.deepEqual(JSON.parse(Buffer.from(claims, "base64url")), { iat: ctx.now / 1000, iss: "team" });
  assert.ok(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, ctx.keys.publicKey,
    Buffer.from(signature, "base64url"), Buffer.from(head + "." + claims)));
  assert.equal(ctx.kv.size, 1);
  ctx.feed.unshift(batch(30, 1));
  await ctx.run();
  ctx.state.delete("pushed:" + id(1)); // Recover via KV.
  ctx.feed.unshift(batch(40, 1));
  await ctx.run();
  assert.equal(ctx.pushes.length, 1);
});

test("token rotation preserves the baseline, new follows and re-enabling cannot replay history", async t => {
  const ctx = await setup(t);
  await ctx.put();
  ctx.now += 100;
  await ctx.put({ ...subscription, cnas: ["Acme", "other"], deviceToken: "bb".repeat(32) });
  ctx.feed = [batch(110, 1, 2)];
  ctx.records[2] = record(2, "other", 80);
  await ctx.run();
  assert.equal(ctx.pushes.length, 1);
  assert.ok(ctx.pushes[0].url.endsWith("bb".repeat(32)));
  await ctx.put({ enabled: false, cnas: [], deviceToken: "" });
  ctx.now += 100;
  await ctx.put();
  ctx.feed.unshift(batch(250, 3));
  await ctx.run();
  assert.equal(ctx.pushes.length, 1);
});

test("subscription is rechecked if disabled during record lookup", async t => {
  const ctx = await setup(t);
  await ctx.put();
  ctx.feed = [batch(1, 1)];
  ctx.records[1] = async () => {
    await ctx.put({ enabled: false, cnas: [], deviceToken: "" });
    return Response.json(record(1));
  };
  await ctx.run();
  assert.equal(ctx.pushes.length, 0);
});

test("source and explicit APNs errors are retried independently with backoff", async t => {
  const ctx = await setup(t);
  await ctx.put();
  ctx.feed = [batch(20, 1, 2)];
  ctx.records[1] = () => new Response(null, { status: 503 });
  ctx.reply = () => Response.json({ reason: "ServiceUnavailable" }, { status: 503 });
  await ctx.run();
  assert.equal(ctx.kv.size, 0);
  assert.equal(ctx.state.get("queue").retries.length, 2);
  delete ctx.reply;
  delete ctx.records[1];
  ctx.now += 5 * 60_000;
  await ctx.run();
  assert.equal(ctx.kv.size, 1);
  ctx.now += 15 * 60_000;
  await ctx.run();
  assert.equal(ctx.kv.size, 2);
  assert.equal(ctx.pushes[0].headers.authorization, ctx.pushes[2].headers.authorization);
  assert.equal(ctx.state.get("queue").retries.length, 0);
});

test("unknown APNs outcomes block replay and invalid tokens are forgotten", async t => {
  const ctx = await setup(t);
  await ctx.put();
  ctx.feed = [batch(5, 1)];
  ctx.reply = () => { throw new Error("timeout"); };
  await ctx.run();
  assert.equal(ctx.state.get("pushed:" + id(1)).status, "uncertain");
  ctx.reply = () => Response.json({ reason: "Unregistered" }, { status: 410 });
  ctx.feed.unshift(batch(10, 1, 2, 3));
  await ctx.run();
  assert.equal(ctx.pushes.length, 2);
  assert.equal(ctx.state.get("subscription").deviceToken, "");
});

test("minimum score, CNA override, muted and unrated entries", async t => {
  const ctx = await setup(t);
  const rules = [
    { cna: "Acme", minimumScore: 9, kevOnly: false, muted: false },
    { cna: "muted", minimumScore: 0, kevOnly: false, muted: true },
    { cna: "lower", minimumScore: 4, kevOnly: false, muted: false },
  ];
  const options = { ...subscription, minimumScore: 7, cnas: ["Acme", "muted", "lower"], rules };
  assert.equal(await ctx.put({ ...options, minimumScore: 6 }), 400);
  assert.equal(await ctx.put({ ...options, rules: [...rules, rules[0]] }), 400);
  assert.equal(await ctx.put(options), 204);
  ctx.feed = [batch(10, 1, 2, 3, 4, 5, 6)];
  ctx.records = { 1: record(1), 2: record(2, "muted"), 3: record(3, "lower"),
    4: record(4), 5: record(5, "lower"), 6: record(6, "lower") };
  ctx.records[1].containers.cna.metrics = [{ cvssV4_0: { baseScore: 8.9 } }];
  ctx.records[3].containers.adp = [];
  ctx.records[5].containers.cna.metrics = [{ cvssV3_0: { baseScore: 6.9 } }];
  ctx.records[6].containers.cna.metrics = [{ cvssV3_0: { baseScore: 7 } }];
  await ctx.run();
  assert.deepEqual(ctx.pushes.map(push => JSON.parse(push.body).cveId), [id(4), id(6)]);
  assert.equal(ctx.catalogReads.length, 0);
});

test("KEV failures use a mirror, retry once available and only filter checked CNAs", async t => {
  const ctx = await setup(t);
  const rule = { cna: "Acme", minimumScore: 0, kevOnly: true, muted: false };
  await ctx.put({ ...subscription, cnas: ["Acme", "other"], rules: [rule] });
  ctx.feed = [batch(10, 1, 2, 3)];
  ctx.records[3] = record(3, "other");
  ctx.catalogError = true;
  await ctx.run();
  assert.equal(ctx.catalogReads.length, 2);
  assert.equal(ctx.state.get("queue").retries.length, 2);
  assert.equal(ctx.pushes.length, 1);
  ctx.catalogError = false;
  ctx.now += 5 * 60_000;
  await ctx.run();
  assert.equal(ctx.catalogReads.length, 3);
  assert.deepEqual(ctx.pushes.map(push => JSON.parse(push.body).cveId), [id(3), id(1)]);
  await ctx.put({ ...subscription, kevOnly: true });
  ctx.feed.unshift(batch(1000, 4));
  await ctx.run();
  assert.equal(ctx.pushes.length, 2);
});

test("quiet hours use local time, cross midnight and resume at the end minute", async t => {
  const ctx = await setup(t);
  const quiet = { start: 22 * 60, end: 9 * 60, timeZone: "Asia/Shanghai" };
  assert.equal(isQuiet(quiet, start), true); // 08:00
  assert.equal(isQuiet(quiet, start + 60 * 60_000), false);
  assert.equal(isQuiet(quiet, start + 14 * 60 * 60_000), true);
  assert.equal(isQuiet({ ...quiet, start: 7 * 60 }, start), true);
  assert.equal(isQuiet({ ...quiet, start: quiet.end }, start), false);
  assert.equal(await ctx.put({ ...subscription, quiet: { ...quiet, start: 1440 } }), 400);
  assert.equal(await ctx.put({ ...subscription, quiet: { ...quiet, timeZone: "Broken/Zone" } }), 400);
  assert.equal(await ctx.put({ ...subscription, quiet }), 204);
  ctx.feed = [batch(10, 1)];
  await ctx.run();
  assert.equal(ctx.reads.length, 0);
  assert.equal(ctx.state.get("queue"), undefined);
  ctx.now += 60 * 60_000;
  await ctx.run();
  assert.equal(ctx.pushes.length, 1);
});

test("a large burst is capped per Cron run and continues on the next run", async t => {
  const ctx = await setup(t);
  await ctx.put();
  ctx.feed = [batch(10, ...Array.from({ length: 25 }, (_, i) => i + 1))];
  await ctx.run();
  assert.equal(ctx.pushes.length, 20);
  ctx.now += 5 * 60_000;
  await ctx.run();
  assert.equal(ctx.pushes.length, 25);
  assert.equal(ctx.kv.size, 25);
  await ctx.run();
  assert.equal(ctx.reads.length, 25);
});

test("case-sensitive CNA identities Snow and SNOW keep distinct subscriptions and rules", async t => {
  const ctx = await setup(t);
  assert.equal(await ctx.put({ ...subscription, cnas: [" Snow "] }), 204);
  ctx.feed = [batch(10, 1, 2)];
  ctx.records = { 1: record(1, "Snow"), 2: record(2, "SNOW") };
  await ctx.run();
  assert.equal(await ctx.put({
    ...subscription, cnas: ["Snow", "SNOW"],
    rules: [{ cna: "Snow", minimumScore: 0, kevOnly: false, muted: true }],
  }), 204);
  ctx.feed.unshift(batch(20, 3, 4));
  ctx.records[3] = record(3, "Snow");
  ctx.records[4] = record(4, "SNOW");
  await ctx.run();
  assert.deepEqual(ctx.pushes.map(push => JSON.parse(push.body).cveId), [id(1), id(4)]);
});
