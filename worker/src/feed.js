const root = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves";
export const deltaURL = root + "/deltaLog.json";
const idPattern = /^CVE-(\d{4})-(\d{4,19})$/;

export function validShortName(s) {
  return typeof s === "string" && s.trim().length > 0 &&
    s.length <= 128 && !/[\u0000-\u001f\u007f-\u009f]/.test(s);
}

// deltaLog is tens of MB, newest first. Stop reading as soon as we reach
// the saved batch. Only retain the current JSON object across chunk boundaries.
async function* batches(stream) {
  const reader = stream.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let phase = "start", depth = 0, quoted = false, escaped = false;
  let parts = [], length = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) throw new Error("Incomplete delta log");
      const chunk = decoder.decode(value, { stream: true });
      let start = depth ? 0 : -1;
      for (let i = 0; i < chunk.length; i++) {
        const c = chunk[i];
        if (depth === 0) {
          if (/\s/.test(c)) continue;
          if (phase === "start" && c === "[") phase = "first";
          else if (phase === "separator" && c === ",") phase = "next";
          else if (phase === "separator" && c === "]") return;
          else if ((phase === "first" || phase === "next") && c === "{") {
            depth = 1;
            start = i;
          } else throw new Error("Invalid delta log");
        } else if (quoted) {
          if (escaped) escaped = false;
          else if (c === "\\") escaped = true;
          else if (c === '"') quoted = false;
        } else if (c === '"') quoted = true;
        else if (c === "{") depth++;
        else if (c === "}" && --depth === 0) {
          parts.push(chunk.slice(start, i + 1));
          yield JSON.parse(parts.join(""));
          parts = [];
          length = 0;
          phase = "separator";
        }
      }
      if (depth) {
        parts.push(chunk.slice(start));
        length += chunk.length - start;
        if (length > 12 * 1024 * 1024) throw new Error("Oversized delta batch");
      }
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
}

// Keep only the oldest unprocessed jobs, including a position within a large
// batch. Advancing straight to the newest timestamp would drop a burst of CVEs.
export async function readDelta(stream, cursor, limit) {
  const jobs = [];
  let previous = Infinity, end = cursor;
  for await (const batch of batches(stream)) {
    const time = Date.parse(batch.fetchTime);
    if (!Number.isFinite(time) || time >= previous || !Array.isArray(batch.new)) {
      throw new Error("Unexpected delta schema or order");
    }
    previous = time;
    if (time < cursor.time) break;
    if (time > end.time || (time === end.time && batch.new.length > end.index)) {
      end = { time, index: batch.new.length };
    }
    const start = time === cursor.time ? cursor.index : 0;
    const next = batch.new.slice(start, start + limit).map((entry, i) => {
      if (!idPattern.test(entry.cveId)) throw new Error("Invalid CVE ID");
      return { id: entry.cveId, time, index: start + i + 1 };
    });
    jobs.unshift(...next);
    if (jobs.length > limit) jobs.length = limit;
    if (time === cursor.time) break;
  }
  if (jobs.length === limit) {
    const { time, index } = jobs.at(-1);
    end = { time, index };
  }
  return { jobs, cursor: end };
}

async function get(url) {
  const response = await fetch(url, {
    redirect: "manual",
    signal: AbortSignal.timeout(30000),
  });
  if (!response.ok) {
    await response.body?.cancel();
    throw new Error("CVE feed HTTP " + response.status);
  }
  return response;
}

export async function nextJobs(cursor, limit) {
  const response = await get(deltaURL);
  return readDelta(response.body, cursor, limit);
}

export async function kevIDs() {
  for (const url of [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
  ]) {
    try {
      const catalog = await (await get(url)).json();
      if (!catalog.vulnerabilities?.length || catalog.count !== catalog.vulnerabilities.length) continue;
      const ids = catalog.vulnerabilities.map(item => item.cveID);
      if (ids.every(id => idPattern.test(id))) return new Set(ids);
    } catch {
      // Try CISA's official GitHub mirror before scheduling another attempt.
    }
  }
  return null;
}

function rating(containers) {
  const sources = [containers.cna, ...(containers.adp || [])];
  for (const source of sources) {
    for (const key of ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"]) {
      for (const metric of source?.metrics || []) {
        const score = metric[key]?.baseScore;
        if (!Number.isFinite(score) || score < 0 || score > 10) continue;
        if (score >= 9 && key !== "cvssV2_0") return { score, severity: "CRITICAL" };
        if (score >= 7) return { score, severity: "HIGH" };
        if (score >= 4) return { score, severity: "MEDIUM" };
        return { score, severity: score > 0 ? "LOW" : "NONE" };
      }
    }
  }
  return { score: null, severity: "UNKNOWN" };
}

export async function readRecord(id) {
  // Never follow URLs supplied by a feed entry.
  const [, year, serial] = idPattern.exec(id);
  const path = [year, serial.slice(0, -3) + "xxx", id + ".json"].join("/");
  const response = await get(root + "/" + path);
  const { cveMetadata: meta, containers } = await response.json();
  if (meta?.cveId !== id) throw new Error("Mismatched CVE");
  if (meta.state !== "PUBLISHED") return null;
  const published = Date.parse(meta.datePublished);
  if (!validShortName(meta.assignerShortName) || !Number.isFinite(published)) {
    throw new Error("Missing publication metadata");
  }
  const descriptions = containers.cna.descriptions || [];
  const text = containers.cna.title || descriptions.find(d => /^zh/i.test(d.lang))?.value ||
    descriptions.find(d => /^en/i.test(d.lang))?.value || descriptions[0]?.value || id;
  return {
    id, published, cna: meta.assignerShortName.trim(), ...rating(containers),
    summary: Array.from(text.replace(/[\x00-\x1f\x7f\s]+/g, " ").trim()).slice(0, 180).join(""),
  };
}
