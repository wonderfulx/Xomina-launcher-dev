import { createClient } from "npm:@supabase/supabase-js@2";

const headers = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
};

function respond(status: number, body: Record<string, unknown>) {
  return new Response(JSON.stringify(body), { status, headers });
}

function keyFromEnv(jsonName: string, legacyName: string): string | null {
  const direct = Deno.env.get(legacyName);
  if (direct) return direct;
  const raw = Deno.env.get(jsonName);
  if (!raw) return null;
  try {
    const keys = JSON.parse(raw) as Record<string, string>;
    return keys.default ?? (Object.keys(keys).length === 1 ? Object.values(keys)[0] : null);
  } catch {
    return null;
  }
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers });
  if (req.method !== "POST") return respond(405, { error: "method_not_allowed" });

  const authHeader = req.headers.get("authorization") ?? "";
  const tokenMatch = authHeader.match(/^Bearer\s+([^\s]+)$/i);
  if (!tokenMatch) return respond(401, { error: "unauthorized" });

  let rawBody: string;
  try {
    rawBody = await req.text();
  } catch {
    return respond(400, { error: "invalid_json" });
  }
  if (new TextEncoder().encode(rawBody).byteLength > 8192) {
    return respond(413, { error: "payload_too_large" });
  }

  let payload: unknown;
  try {
    payload = JSON.parse(rawBody);
  } catch {
    return respond(400, { error: "invalid_json" });
  }
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
    return respond(400, { error: "invalid_payload" });
  }

  const body = payload as Record<string, unknown>;
  const reportId = body.report_id;
  const action = body.action;
  const reason = body.reason;
  const expiresAt = body.expires_at ?? null;
  const actions = [
    "warn", "mute", "temporary_ban", "permanent_ban",
    "content_restriction", "account_restriction", "revoke",
  ];

  if (
    typeof reportId !== "string" ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(reportId) ||
    typeof action !== "string" ||
    !actions.includes(action) ||
    typeof reason !== "string" ||
    reason.trim().length < 1 ||
    reason.length > 1000 ||
    (expiresAt !== null && (
      typeof expiresAt !== "string" ||
      !Number.isFinite(Date.parse(expiresAt))
    ))
  ) {
    return respond(400, { error: "invalid_moderation_request" });
  }

  const url = Deno.env.get("SUPABASE_URL");
  const publishableKey = keyFromEnv(
    "SUPABASE_PUBLISHABLE_KEYS",
    "SUPABASE_PUBLISHABLE_KEY",
  ) ?? Deno.env.get("SUPABASE_ANON_KEY");
  const secretKey = keyFromEnv(
    "SUPABASE_SECRET_KEYS",
    "SUPABASE_SERVICE_ROLE_KEY",
  );
  if (!url || !publishableKey || !secretKey) {
    return respond(503, { error: "service_unavailable" });
  }

  const userClient = createClient(url, publishableKey, {
    auth: { persistSession: false, autoRefreshToken: false },
    global: { headers: { Authorization: authHeader } },
  });
  const { data: userData, error: authError } = await userClient.auth.getUser(tokenMatch[1]);
  if (authError || !userData.user) return respond(401, { error: "unauthorized" });

  const adminClient = createClient(url, secretKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const { data: actionId, error } = await adminClient.rpc("apply_moderation_action", {
    p_actor_id: userData.user.id,
    p_report_id: reportId,
    p_action: action,
    p_reason: reason.trim(),
    p_expires_at: expiresAt,
  });

  if (error) {
    if (error.code === "42501") return respond(403, { error: "insufficient_permissions" });
    if (error.code === "P0002") return respond(404, { error: "report_not_found" });
    if (error.code === "55000") return respond(409, { error: "report_already_closed" });
    if (error.code === "22023") return respond(400, { error: "invalid_moderation_request" });
    return respond(500, { error: "moderation_action_failed" });
  }

  return respond(200, { ok: true, action_id: actionId });
});
