import { validShortName } from "./feed.js";

const validScore = score => [0, 4, 7, 9].includes(score);
const validMinute = n => Number.isInteger(n) && n >= 0 && n < 1440;

function localClock(timeZone) {
  return new Intl.DateTimeFormat("en-GB", {
    timeZone, hourCycle: "h23", hour: "2-digit", minute: "2-digit",
  });
}

export function isQuiet(quiet, now) {
  if (!quiet || quiet.start === quiet.end) return false;
  const parts = localClock(quiet.timeZone).formatToParts(now);
  const minutes = Number(parts.find(p => p.type === "hour").value) * 60 +
    Number(parts.find(p => p.type === "minute").value);
  return quiet.start < quiet.end
    ? minutes >= quiet.start && minutes < quiet.end
    : minutes >= quiet.start || minutes < quiet.end;
}

export function normalize(input) {
  if (!input || typeof input.enabled !== "boolean" || typeof input.deviceToken !== "string" ||
      !Array.isArray(input.cnas) || input.cnas.length > 1024 || !input.cnas.every(validShortName)) {
    return null;
  }
  if ((input.enabled || input.deviceToken) && !/^(?:[0-9a-f]{2}){1,512}$/i.test(input.deviceToken)) {
    return null;
  }
  if (!input.enabled) return { deviceToken: "", cnas: [] };
  const { minimumScore = 0, kevOnly = false, quiet = null, rules = [] } = input;
  if (!validScore(minimumScore) || typeof kevOnly !== "boolean" ||
      !Array.isArray(rules) || rules.length > 1024) return null;
  const settings = { minimumScore, kevOnly, rules: [] };
  if (quiet !== null) {
    const { start, end, timeZone } = quiet;
    if (!validMinute(start) || !validMinute(end) || typeof timeZone !== "string" ||
        !/^[a-zA-Z][a-zA-Z0-9_+./-]{0,99}$/.test(timeZone)) return null;
    try { localClock(timeZone); } catch { return null; }
    settings.quiet = { start, end, timeZone };
  }
  // Case is part of CNA identity. "Snow" and "SNOW" are different issuers.
  const names = new Set(input.cnas.map(name => name.trim()));
  const seen = new Set();
  for (const rule of rules) {
    if (!validShortName(rule?.cna) || !validScore(rule.minimumScore) ||
        typeof rule.kevOnly !== "boolean" || typeof rule.muted !== "boolean") return null;
    const cna = rule.cna.trim();
    if (!names.has(cna) || seen.has(cna)) return null;
    seen.add(cna);
    settings.rules.push({ cna, minimumScore: rule.minimumScore, muted: rule.muted, kevOnly: rule.kevOnly });
  }
  return { deviceToken: input.deviceToken.toLowerCase(), cnas: [...names], ...settings };
}

export async function subscribe(storage, { cnas, ...settings }) {
  const previous = await storage.get("subscription");
  const since = new Map(previous?.follows);
  const now = Date.now();
  // A token refresh or an identical PUT must not reset the baseline.
  const follows = cnas.map(name => [name, since.get(name) ?? now]);
  await storage.put("subscription", { ...settings, follows });
}

export function decision(subscription, record) {
  const name = record.cna;
  const start = new Map(subscription.follows).get(name);
  const rule = subscription.rules?.find(rule => rule.cna === name);
  const minimum = Math.max(subscription.minimumScore ?? 0, rule?.minimumScore ?? 0);
  if (start === undefined || record.published < start || rule?.muted ||
      (minimum > 0 && (record.score === null || record.score < minimum))) return "skip";
  return subscription.kevOnly || rule?.kevOnly ? "check-kev" : "send";
}
