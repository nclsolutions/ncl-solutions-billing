const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS"
};
const PIN_SESSION_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024;
const PIN_SETTINGS_PATH = "ncl_pin_settings";
const PIN_SESSIONS_PATH = "ncl_pin_sessions";
const SHOP_STATE_PATH = "ncl_app_state";

type JsonRecord = Record<string, unknown>;

function jsonResponse(body: JsonRecord, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" }
  });
}

async function responseMessage(response: Response, fallback: string) {
  const body = await response.text();
  if (!body) return fallback;
  try {
    const parsed = JSON.parse(body);
    return parsed.message || parsed.error || parsed.details || fallback;
  } catch {
    return body.slice(0, 240) || fallback;
  }
}

function toHex(bytes: Uint8Array) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function sha256(value: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return toHex(new Uint8Array(digest));
}

function equalHash(left: string, right: string) {
  if (!/^[a-f0-9]{64}$/i.test(left) || !/^[a-f0-9]{64}$/i.test(right)) return false;
  let mismatch = 0;
  for (let index = 0; index < left.length; index++) {
    mismatch |= left.charCodeAt(index) ^ right.charCodeAt(index);
  }
  return mismatch === 0;
}

function serviceHeaders(extra: Record<string, string> = {}) {
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!serviceKey) throw new Error("The PIN service is not configured.");
  return {
    apikey: serviceKey,
    Authorization: `Bearer ${serviceKey}`,
    ...extra
  };
}

async function databaseRequest(path: string, init: RequestInit = {}) {
  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  if (!supabaseUrl) throw new Error("The PIN service is not configured.");
  return fetch(`${supabaseUrl}/rest/v1/${path}`, {
    ...init,
    headers: serviceHeaders(init.headers as Record<string, string> || {})
  });
}

async function databaseRpc(name: string, body: JsonRecord) {
  const response = await databaseRequest(`rpc/${name}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  if (!response.ok) throw new Error(await responseMessage(response, `PIN security check failed (${response.status}).`));
  const text = await response.text();
  if (!text.trim()) return null;
  try {
    return JSON.parse(text);
  } catch {
    throw new Error("PIN security check returned an invalid response.");
  }
}

async function readSharedPinHash() {
  const response = await databaseRequest(`${PIN_SETTINGS_PATH}?select=pin_hash&id=eq.1&limit=1`, {
    cache: "no-store"
  });
  if (!response.ok) throw new Error(await responseMessage(response, "Could not read the shared PIN settings."));
  const rows = await response.json();
  if (!Array.isArray(rows) || !rows[0] || typeof rows[0].pin_hash !== "string") {
    throw new Error("The shared PIN has not been configured.");
  }
  return rows[0].pin_hash as string;
}

function makeSessionToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function getClientAddress(request: Request) {
  return request.headers.get("cf-connecting-ip")
    || request.headers.get("x-real-ip")
    || request.headers.get("x-forwarded-for")?.split(",")[0].trim()
    || "unknown";
}

async function login(request: Request, body: JsonRecord) {
  const pin = typeof body.pin === "string" ? body.pin : "";
  const deviceId = typeof body.device_id === "string" ? body.device_id : "";
  const deviceLabel = typeof body.device_label === "string" ? body.device_label.trim() : "";
  if (!/^\d{4,12}$/.test(pin)) return jsonResponse({ error: "Enter a 4–12 digit PIN." }, 400);
  if (!/^[a-zA-Z0-9-]{12,80}$/.test(deviceId)) return jsonResponse({ error: "This device could not be identified." }, 400);
  if (!deviceLabel || deviceLabel.length > 60) return jsonResponse({ error: "Enter a device name between 1 and 60 characters." }, 400);

  const clientKey = await sha256(getClientAddress(request));
  const isLocked = await databaseRpc("ncl_pin_is_locked", { p_client_key: clientKey });
  if (isLocked === true) return jsonResponse({ error: "Too many incorrect PIN attempts. Try again in 15 minutes." }, 429);

  const pinHash = await sha256(pin);
  if (!equalHash(pinHash, await readSharedPinHash())) {
    const locked = await databaseRpc("ncl_pin_record_failure", { p_client_key: clientKey });
    return jsonResponse({
      error: locked === true
        ? "Too many incorrect PIN attempts. Try again in 15 minutes."
        : "Incorrect PIN. Try again."
    }, locked === true ? 429 : 401);
  }
  await databaseRpc("ncl_pin_clear_attempts", { p_client_key: clientKey });

  const now = new Date();
  const expiresAt = new Date(now.getTime() + PIN_SESSION_MS).toISOString();
  const token = makeSessionToken();
  const tokenHash = await sha256(token);
  const oldDeviceSessions = await databaseRequest(`${PIN_SESSIONS_PATH}?device_id=eq.${encodeURIComponent(deviceId)}`, {
    method: "DELETE"
  });
  if (!oldDeviceSessions.ok) throw new Error(await responseMessage(oldDeviceSessions, "Could not refresh this device session."));

  const cleanup = await databaseRequest(`${PIN_SESSIONS_PATH}?expires_at=lt.${encodeURIComponent(now.toISOString())}`, {
    method: "DELETE"
  });
  if (!cleanup.ok) throw new Error(await responseMessage(cleanup, "Could not clean up expired device sessions."));

  const saveSession = await databaseRequest(PIN_SESSIONS_PATH, {
    method: "POST",
    headers: { "Content-Type": "application/json", Prefer: "return=minimal" },
    body: JSON.stringify({
      token_hash: tokenHash,
      device_id: deviceId,
      device_label: deviceLabel,
      created_at: now.toISOString(),
      last_seen: now.toISOString(),
      expires_at: expiresAt
    })
  });
  if (!saveSession.ok) throw new Error(await responseMessage(saveSession, "Could not create a device session."));
  return jsonResponse({ token, expires_at: expiresAt });
}

async function findSession(request: Request) {
  const token = request.headers.get("Authorization")?.replace(/^Bearer\s+/i, "") || "";
  if (!/^[A-Za-z0-9_-]{40,60}$/.test(token)) return null;
  const tokenHash = await sha256(token);
  const response = await databaseRequest(
    `${PIN_SESSIONS_PATH}?select=token_hash,device_id,device_label&token_hash=eq.${tokenHash}&expires_at=gt.${encodeURIComponent(new Date().toISOString())}&limit=1`,
    { cache: "no-store" }
  );
  if (!response.ok) throw new Error(await responseMessage(response, "Could not verify the device session."));
  const rows = await response.json();
  return Array.isArray(rows) && rows[0] ? rows[0] : null;
}

async function touchSession(session: JsonRecord, deviceLabel?: string) {
  const tokenHash = String(session.token_hash);
  const payload: JsonRecord = { last_seen: new Date().toISOString() };
  if (deviceLabel) payload.device_label = deviceLabel;
  const response = await databaseRequest(`${PIN_SESSIONS_PATH}?token_hash=eq.${tokenHash}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json", Prefer: "return=minimal" },
    body: JSON.stringify(payload)
  });
  if (!response.ok) throw new Error(await responseMessage(response, "Could not update this device session."));
}

async function handleAuthenticatedAction(action: string, body: JsonRecord, session: JsonRecord) {
  const tokenHash = String(session.token_hash);
  const deviceLabel = typeof body.device_label === "string" ? body.device_label.trim() : undefined;
  if (deviceLabel !== undefined && (deviceLabel.length < 1 || deviceLabel.length > 60)) {
    return jsonResponse({ error: "Enter a device name between 1 and 60 characters." }, 400);
  }
  await touchSession(session, deviceLabel);

  if (action === "heartbeat") return jsonResponse({ ok: true });

  if (action === "state_read") {
    const response = await databaseRequest(
      `${SHOP_STATE_PATH}?select=data,updated_at&id=eq.ncl-main-shop&limit=1`,
      { cache: "no-store" }
    );
    if (!response.ok) throw new Error(await responseMessage(response, "Could not load live shop data."));
    const rows = await response.json();
    return jsonResponse({ data: rows[0]?.data || null, updated_at: rows[0]?.updated_at || "" });
  }

  if (action === "state_write") {
    const data = body.data;
    if (!data || typeof data !== "object" || Array.isArray(data) ||
        !Array.isArray((data as JsonRecord).products) ||
        !Array.isArray((data as JsonRecord).sales) ||
        !Array.isArray((data as JsonRecord).customers)) {
      return jsonResponse({ error: "The shop data was not in a valid format." }, 400);
    }
    if (new TextEncoder().encode(JSON.stringify(data)).length > MAX_SNAPSHOT_BYTES) {
      return jsonResponse({ error: "Shop data is too large to sync. Remove some product photos and try again." }, 413);
    }
    const now = new Date().toISOString();
    const response = await databaseRequest(`${SHOP_STATE_PATH}?on_conflict=id`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Prefer: "resolution=merge-duplicates,return=minimal" },
      body: JSON.stringify({ id: "ncl-main-shop", data, updated_at: now })
    });
    if (!response.ok) throw new Error(await responseMessage(response, "Could not save live shop data."));
    return jsonResponse({ updated_at: now });
  }

  if (action === "device_list") {
    const response = await databaseRequest(
      `${PIN_SESSIONS_PATH}?select=device_id,device_label,last_seen,expires_at&order=last_seen.desc&limit=100`,
      { cache: "no-store" }
    );
    if (!response.ok) throw new Error(await responseMessage(response, "Could not load live devices."));
    return jsonResponse({ devices: await response.json() });
  }

  if (action === "pin_change") {
    const currentPin = typeof body.current_pin === "string" ? body.current_pin : "";
    const newPin = typeof body.new_pin === "string" ? body.new_pin : "";
    if (!/^\d{4,12}$/.test(newPin)) return jsonResponse({ error: "Use a new PIN with 4–12 digits." }, 400);
    if (!equalHash(await sha256(currentPin), await readSharedPinHash())) {
      return jsonResponse({ error: "The current shared PIN is incorrect." }, 401);
    }
    const response = await databaseRequest(`${PIN_SETTINGS_PATH}?id=eq.1`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Prefer: "return=minimal" },
      body: JSON.stringify({ pin_hash: await sha256(newPin), updated_at: new Date().toISOString() })
    });
    if (!response.ok) throw new Error(await responseMessage(response, "Could not change the shared PIN."));
    const revokeOtherSessions = await databaseRequest(`${PIN_SESSIONS_PATH}?token_hash=neq.${tokenHash}`, {
      method: "DELETE"
    });
    if (!revokeOtherSessions.ok) {
      throw new Error(await responseMessage(revokeOtherSessions, "The PIN changed, but other devices could not be signed out."));
    }
    return jsonResponse({ message: "Shared PIN changed. Other devices must sign in again." });
  }

  if (action === "logout") {
    const response = await databaseRequest(`${PIN_SESSIONS_PATH}?token_hash=eq.${tokenHash}`, {
      method: "DELETE"
    });
    if (!response.ok) throw new Error(await responseMessage(response, "Could not sign out this device."));
    return jsonResponse({ ok: true });
  }

  return jsonResponse({ error: "Unknown PIN service action." }, 400);
}

Deno.serve(async (request: Request) => {
  if (request.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (request.method !== "POST") return jsonResponse({ error: "Method not allowed." }, 405);

  try {
    const contentLength = Number(request.headers.get("content-length") || 0);
    if (contentLength > MAX_SNAPSHOT_BYTES + 65536) {
      return jsonResponse({ error: "Request is too large." }, 413);
    }
    const body = await request.json() as JsonRecord;
    const action = typeof body.action === "string" ? body.action : "";
    if (action === "login") return await login(request, body);

    const session = await findSession(request);
    if (!session) return jsonResponse({ error: "Session expired. Enter the shared PIN again." }, 401);
    return await handleAuthenticatedAction(action, body, session);
  } catch (error) {
    console.error("PIN gateway request failed.", error);
    return jsonResponse({
      error: error instanceof Error ? error.message : "The PIN service could not complete this request."
    }, 500);
  }
});
