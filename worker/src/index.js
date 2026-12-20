import { tick } from "./monitor.js";
import { normalize, subscribe } from "./policy.js";

function singleton(env) {
  return env.MONITOR.get(env.MONITOR.idFromName("private-device"));
}

async function authorized(header, secret) {
  if (typeof secret !== "string" || !/^[!-~]{32,256}$/.test(secret) || !header?.startsWith("Bearer ")) return false;
  const hash = async value =>
    new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
  const [actual, expected] = await Promise.all([hash(header.slice(7)), hash(secret)]);
  if (crypto.subtle.timingSafeEqual) return crypto.subtle.timingSafeEqual(actual, expected);
  // Node test runtime lacks the Workers timingSafeEqual extension.
  let difference = 0;
  for (let i = 0; i < expected.length; i++) difference |= actual[i] ^ expected[i];
  return difference === 0;
}

async function readSubscription(request) {
  if (!request.body || !/^application\/json(?:\s*;|$)/i.test(request.headers.get("Content-Type"))) return null;
  const reader = request.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let total = 0, text = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return normalize(JSON.parse(text + decoder.decode()));
      total += value.byteLength;
      if (total > 96 * 1024) return null;
      text += decoder.decode(value, { stream: true });
    }
  } catch {
    return null;
  } finally {
    await reader.cancel().catch(() => {});
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname !== "/v1/subscription") return new Response(null, { status: 404 });
    if (url.protocol !== "https:") return new Response(null, { status: 400 });
    if (request.method !== "PUT") return new Response(null, { status: 405, headers: { Allow: "PUT" } });
    if (!await authorized(request.headers.get("Authorization"), env.SYNC_SECRET)) {
      return new Response(null, { status: 401 });
    }
    const input = await readSubscription(request);
    if (!input) return new Response(null, { status: 400 });
    return singleton(env).fetch("https://monitor.internal/subscription", {
      method: "PUT", body: JSON.stringify(input),
    });
  },

  async scheduled(_event, env) {
    const response = await singleton(env).fetch("https://monitor.internal/check");
    if (!response.ok) throw new Error("Monitor check failed");
  },
};

// Only reachable via the private binding. The singleton serializes Cron runs.
// Allow subscription changes while a run is waiting on upstream I/O.
export class Monitor {
  constructor(state, env) {
    this.storage = state.storage;
    this.env = env;
    this.running = false;
  }

  async fetch(request) {
    if (request.method === "PUT") {
      await subscribe(this.storage, await request.json());
    } else if (!this.running) {
      this.running = true;
      try {
        await tick(this.storage, this.env);
      } finally {
        this.running = false;
      }
    }
    return new Response(null, { status: 204 });
  }
}
