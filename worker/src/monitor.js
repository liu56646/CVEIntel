import { nextJobs, readRecord, kevIDs } from "./feed.js";
import { preparePush } from "./apns.js";
import { decision, isQuiet } from "./policy.js";

const BATCH_SIZE = 20;
const MAX_RETRIES = 128;
const MINUTE = 60_000;

const PAUSED = Symbol("quiet");

// Return a delay only for retryable failures. A durable claim is made before
// the network call. If the outcome is unknown we prefer a missed alert to a
// second notification for an already accepted CVE.
async function deliver(storage, env, record, getKEV) {
  const key = "pushed:" + record.id;
  if (await storage.get(key) || await env.PUSHED.get(key)) return;
  const send = await preparePush(storage, env, record);
  let current = await storage.get("subscription");
  if (decision(current, record) === "check-kev") {
    const catalog = await getKEV();
    if (!catalog) return 5 * MINUTE;
    if (!catalog.has(record.id)) return;
    current = await storage.get("subscription");
  }
  if (decision(current, record) === "skip") return;
  if (isQuiet(current.quiet, Date.now())) return PAUSED;
  await storage.put(key, { status: "uncertain", time: Date.now() });
  let result;
  try {
    result = await send(current.deviceToken);
  } catch {
    console.warn("APNs outcome uncertain", record.id);
    return;
  }
  if (result.status === 200) {
    const accepted = { status: "accepted", time: Date.now() };
    await storage.put(key, accepted);
    try {
      await env.PUSHED.put(key, JSON.stringify(accepted));
    } catch {
      console.warn("KV receipt write failed", record.id);
    }
    return;
  }

  await storage.delete(key);
  const { status, reason } = result;
  console.warn("APNs rejected", record.id, status, reason);
  if (status === 410 || ["BadDeviceToken", "DeviceTokenNotForTopic", "Unregistered"].includes(reason)) {
    const latest = await storage.get("subscription");
    if (latest.deviceToken === current.deviceToken) {
      await storage.put("subscription", { deviceToken: "", follows: [] });
    }
  } else if (reason === "ExpiredProviderToken") {
    await storage.delete("jwt");
    return 5 * MINUTE;
  } else if (status === 429 || status >= 500) {
    return 20 * MINUTE;
  }
}

export async function tick(storage, env) {
  const subscription = await storage.get("subscription");
  if (!subscription?.follows.length) return;
  const now = Date.now();
  if (isQuiet(subscription.quiet, now)) return;
  let kev;
  const getKEV = () => kev ??= kevIDs();
  const baseline = Math.min(...subscription.follows.map(([, since]) => since));
  const queue = await storage.get("queue") ?? { retries: [] };
  if (!queue.cursor || queue.cursor.time < baseline) queue.cursor = { time: baseline, index: 0 };

  const jobs = [], waiting = [];
  for (const job of queue.retries) {
    if (job.time < baseline) continue;
    if (job.due <= now && jobs.length < BATCH_SIZE) jobs.push(job);
    else waiting.push(job);
  }
  const limit = Math.min(BATCH_SIZE - jobs.length, MAX_RETRIES - jobs.length - waiting.length);
  let feedFailed = false;
  if (limit > 0) {
    try {
      const page = await nextJobs(queue.cursor, limit);
      queue.cursor = page.cursor;
      const ids = new Set([...waiting, ...jobs].map(job => job.id));
      for (const job of page.jobs) {
        if (ids.has(job.id)) continue;
        jobs.push(job);
        ids.add(job.id);
      }
    } catch {
      // A feed outage must not block already scheduled retries.
      feedFailed = true;
    }
  }

  groups: for (let i = 0; i < jobs.length; i += 4) {
    const group = jobs.slice(i, i + 4);
    const results = await Promise.allSettled(group.map(job => readRecord(job.id)));
    for (const [index, job] of group.entries()) {
      const result = results[index];
      let delay;
      if (result.status === "rejected") {
        delay = 5 * MINUTE;
      } else if (result.value && decision(subscription, result.value) !== "skip") {
        delay = await deliver(storage, env, result.value, getKEV);
      }
      if (delay === PAUSED) {
        waiting.push(...jobs.slice(i + index).map(job => ({ ...job, due: 0 })));
        break groups;
      }
      if (!delay) continue;
      const tries = (job.tries ?? 0) + 1;
      if (tries > 4) console.warn("Retry limit reached", job.id);
      else waiting.push({ ...job, tries, due: Date.now() + delay * 2 ** (tries - 1) });
    }
  }
  await storage.put("queue", { cursor: queue.cursor, retries: waiting });
  console.log("Monitor checked", jobs.length, "pending retries", waiting.length);
  if (feedFailed) throw new Error("Unable to read delta log");
}
