const encoder = new TextEncoder();

function base64URL(bytes) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function segment(value) {
  return base64URL(encoder.encode(JSON.stringify(value)));
}

// Keep the provider token private to the singleton even across object eviction.
// A new token on every notification may cause TooManyProviderTokenUpdates.
async function providerToken(storage, env) {
  const { APNS_TEAM_ID: iss, APNS_KEY_ID: kid, APNS_PRIVATE_KEY: pem } = env;
  if (!iss || !kid || !pem) throw new Error("Missing APNs secrets");
  const iat = Math.floor(Date.now() / 1000);
  const cached = await storage.get("jwt");
  if (cached?.iss === iss && cached.kid === kid && iat >= cached.iat && iat - cached.iat < 3000) {
    return cached.token;
  }
  const der = atob(pem.replace(/-----[^-]+-----|\\n|\s/g, ""));
  const key = await crypto.subtle.importKey(
    "pkcs8", Uint8Array.from(der, c => c.charCodeAt(0)),
    { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"],
  );
  const body = segment({ alg: "ES256", kid }) + "." + segment({ iss, iat });
  const bytes = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" }, key, encoder.encode(body),
  );
  const token = body + "." + base64URL(new Uint8Array(bytes));
  await storage.put("jwt", { iss, kid, iat, token });
  return token;
}

export async function preparePush(storage, env, record) {
  const { id: cveId, cna, severity, summary } = record;
  if (!["sandbox", "production"].includes(env.APNS_ENVIRONMENT) || !env.APNS_TOPIC) {
    throw new Error("Missing APNs configuration");
  }
  const origin = env.APNS_ENVIRONMENT === "sandbox"
    ? "https://api.sandbox.push.apple.com" : "https://api.push.apple.com";
  const body = JSON.stringify({
    aps: { alert: { title: cveId + " · " + cna + " · " + severity, body: summary }, sound: "default" },
    cveId, cna, severity, summary, route: "cveintel://cve/" + cveId,
  });
  if (encoder.encode(body).length > 4096) throw new Error("Oversized payload");
  const headers = {
    authorization: "bearer " + await providerToken(storage, env),
    "content-type": "application/json",
    "apns-topic": env.APNS_TOPIC,
    "apns-push-type": "alert",
    "apns-priority": "10",
    "apns-expiration": String(Math.floor(Date.now() / 1000) + 86400),
    "apns-collapse-id": cveId,
  };
  return async deviceToken => {
    const response = await fetch(origin + "/3/device/" + deviceToken, {
      method: "POST", headers, body, redirect: "manual", signal: AbortSignal.timeout(15000),
    });
    const status = response.status;
    const reason = status === 200 ? null : (await response.json().catch(() => ({}))).reason;
    return { status, reason };
  };
}
