import { createClient } from "npm:@supabase/supabase-js@2";

const headers = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
  "Pragma": "no-cache",
};

function respond(status: number, body: Record<string, unknown>) {
  return new Response(JSON.stringify(body), { status, headers });
}

function configuredKey(): string | null {
  const direct = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (direct) return direct;
  const secret = Deno.env.get("SUPABASE_SECRET_KEYS");
  if (!secret) return null;
  try {
    const keys = JSON.parse(secret) as Record<string, string>;
    return keys.default ?? (Object.keys(keys).length === 1 ? Object.values(keys)[0] : null);
  } catch {
    return null;
  }
}

function validPassword(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const bytes = new TextEncoder().encode(value).byteLength;
  return bytes >= 12 && bytes <= 72;
}

function validUsername(value: unknown): value is string {
  return typeof value === "string" && /^[a-z0-9_]{3,24}$/i.test(value);
}

function clientRateKey(req: Request): string {
  const forwarded = req.headers.get("cf-connecting-ip")
    ?? req.headers.get("x-real-ip")
    ?? req.headers.get("x-forwarded-for")?.split(",")[0]
    ?? "unknown";
  return forwarded.trim().slice(0, 128) || "unknown";
}

function bearer(req: Request): string | null {
  const value = req.headers.get("authorization") ?? "";
  const match = value.match(/^Bearer\s+([0-9a-f]{64})$/i);
  return match?.[1] ?? null;
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers });
  if (req.method !== "POST") return respond(405, { error: "method_not_allowed" });

  const contentType = req.headers.get("content-type") ?? "";
  if (!contentType.toLowerCase().startsWith("application/json")) {
    return respond(415, { error: "content_type_required" });
  }

  const declaredLength = Number(req.headers.get("content-length") ?? "0");
  if (declaredLength > 4096) return respond(413, { error: "payload_too_large" });

  let raw: string;
  try {
    raw = await req.text();
  } catch {
    return respond(400, { error: "invalid_json" });
  }
  if (new TextEncoder().encode(raw).byteLength > 4096) {
    return respond(413, { error: "payload_too_large" });
  }

  let payload: unknown;
  try {
    payload = JSON.parse(raw);
  } catch {
    return respond(400, { error: "invalid_json" });
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return respond(400, { error: "invalid_payload" });
  }

  const body = payload as Record<string, unknown>;
  const action = body.action;
  if (typeof action !== "string" || !["register", "login", "refresh", "me", "logout", "recover"].includes(action)) {
    return respond(400, { error: "invalid_action" });
  }

  const url = Deno.env.get("SUPABASE_URL");
  const key = configuredKey();
  if (!url || !key) return respond(503, { error: "service_unavailable" });

  const admin = createClient(url, key, {
    auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
  });
  const clientLabel = typeof body.client_label === "string" ? body.client_label.slice(0, 80) : "Xomina Launcher";

  try {
    if (action === "register") {
      if (!validUsername(body.username) || !validPassword(body.password)) {
        return respond(400, { error: "invalid_registration" });
      }
      const rateKey = clientRateKey(req);
      const { data, error } = await admin.rpc("xomina_register", {
        p_username: body.username.toLowerCase(),
        p_password: body.password,
        p_client_label: clientLabel,
        p_rate_key: rateKey,
      });
      if (error) {
        if (error.code === "23505") return respond(409, { error: "username_taken" });
        if (error.code === "22023") return respond(400, { error: "invalid_registration" });
        return respond(500, { error: "registration_failed" });
      }
      if (data?.error === "rate_limited") return respond(429, { error: "rate_limited" });
      return respond(201, { ok: true, ...data });
    }

    if (action === "login") {
      if (!validUsername(body.username) || !validPassword(body.password)) {
        return respond(400, { error: "invalid_credentials" });
      }
      const forwarded = req.headers.get("cf-connecting-ip") ?? "unknown";
      const rateKey = forwarded.slice(0, 128);
      const { data, error } = await admin.rpc("xomina_login", {
        p_username: body.username.toLowerCase(),
        p_password: body.password,
        p_rate_key: rateKey,
        p_client_label: clientLabel,
      });
      if (error) {
        if (error.message === "rate_limited") return respond(429, { error: "rate_limited" });
        if (error.code === "28000") return respond(401, { error: "invalid_credentials" });
        return respond(500, { error: "login_failed" });
      }
      return respond(200, { ok: true, ...data });
    }

    if (action === "refresh") {
      const token = body.refresh_token;
      if (typeof token !== "string" || !/^[0-9a-f]{64}$/.test(token)) {
        return respond(401, { error: "invalid_session" });
      }
      const { data, error } = await admin.rpc("xomina_refresh", { p_refresh_token: token });
      if (error) return respond(401, { error: "invalid_session" });
      return respond(200, { ok: true, ...data });
    }

    if (action === "me") {
      const token = bearer(req);
      if (!token) return respond(401, { error: "unauthorized" });
      const { data, error } = await admin.rpc("xomina_authenticate_access", { p_access_token: token });
      if (error) return respond(401, { error: "unauthorized" });
      return respond(200, { ok: true, ...data });
    }

    if (action === "logout") {
      const token = body.refresh_token;
      if (typeof token !== "string" || !/^[0-9a-f]{64}$/.test(token)) {
        return respond(200, { ok: true });
      }
      await admin.rpc("xomina_logout", { p_refresh_token: token });
      return respond(200, { ok: true });
    }

    if (action === "recover") {
      if (!validUsername(body.username) || typeof body.recovery_code !== "string" ||
          !/^[0-9a-f]{48}$/.test(body.recovery_code) || !validPassword(body.new_password)) {
        return respond(400, { error: "invalid_recovery_request" });
      }
      const { data, error } = await admin.rpc("xomina_recover", {
        p_username: body.username.toLowerCase(),
        p_recovery_code: body.recovery_code,
        p_new_password: body.new_password,
        p_client_label: clientLabel,
      });
      if (error) return respond(401, { error: "invalid_recovery" });
      return respond(200, { ok: true, ...data });
    }
  } catch {
    return respond(500, { error: "service_unavailable" });
  }

  return respond(400, { error: "invalid_action" });
});
