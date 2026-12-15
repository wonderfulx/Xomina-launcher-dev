import { createClient } from "npm:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
};

function json(status: number, body: Record<string, unknown>) {
  return new Response(JSON.stringify(body), { status, headers: corsHeaders });
}

function configuredKey(rawName: string, legacyName: string): string | null {
  const direct = Deno.env.get(legacyName);
  if (direct) return direct;
  const raw = Deno.env.get(rawName);
  if (!raw) return null;
  try {
    const keys = JSON.parse(raw) as Record<string, string>;
    return keys.default ?? (Object.keys(keys).length === 1 ? Object.values(keys)[0] : null);
  } catch {
    return null;
  }
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }
  if (req.method !== "POST") {
    return json(405, { error: "method_not_allowed" });
  }

  const authHeader = req.headers.get("authorization") ?? "";
  const match = authHeader.match(/^Bearer\s+([^\s]+)$/i);
  if (!match) return json(401, { error: "unauthorized" });

  let rawBody: string;
  try {
    rawBody = await req.text();
  } catch {
    return json(400, { error: "invalid_json" });
  }
  if (new TextEncoder().encode(rawBody).byteLength > 8192) {
    return json(413, { error: "payload_too_large" });
  }

  let payload: unknown;
  try {
    payload = JSON.parse(rawBody);
  } catch {
    return json(400, { error: "invalid_json" });
  }

  if (
    payload === null ||
    typeof payload !== "object" ||
    Array.isArray(payload)
  ) {
    return json(400, { error: "invalid_payload" });
  }

  const body = payload as Record<string, unknown>;
  const targetIssuer = body.target_issuer;
  const targetSubject = body.target_subject;
  const category = body.category;
  const details = body.details ?? "";

  if (
    targetIssuer !== "millida" ||
    typeof targetSubject !== "string" ||
    targetSubject.length < 1 ||
    targetSubject.length > 200 ||
    typeof category !== "string" ||
    ![
      "harassment",
      "threats",
      "minor_safety",
      "sexual_exploitation",
      "drugs",
      "terrorism",
      "spam",
      "other",
    ].includes(category) ||
    typeof details !== "string" ||
    details.length > 2000
  ) {
    return json(400, { error: "invalid_report" });
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const publishableKey = configuredKey(
    "SUPABASE_PUBLISHABLE_KEYS",
    "SUPABASE_PUBLISHABLE_KEY",
  ) ?? Deno.env.get("SUPABASE_ANON_KEY");
  const secretKey = configuredKey(
    "SUPABASE_SECRET_KEYS",
    "SUPABASE_SERVICE_ROLE_KEY",
  );

  if (!supabaseUrl || !publishableKey || !secretKey) {
    return json(503, { error: "service_unavailable" });
  }

  const userClient = createClient(supabaseUrl, publishableKey, {
    auth: { persistSession: false, autoRefreshToken: false },
    global: { headers: { Authorization: authHeader } },
  });

  // Gateway JWT verification is disabled for CORS preflight. Every POST
  // is independently authenticated against Supabase Auth before any write.
  const { data: userData, error: authError } = await userClient.auth.getUser(match[1]);
  if (authError || !userData.user) {
    return json(401, { error: "unauthorized" });
  }

  // The privileged key is used only server-side, after identity verification.
  // It is never returned to the caller or embedded in the launcher.
  const adminClient = createClient(supabaseUrl, secretKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  const { data: reportId, error: rpcError } = await adminClient.rpc(
    "submit_moderation_report",
    {
      p_reporter_id: userData.user.id,
      p_target_issuer: targetIssuer,
      p_target_subject: targetSubject,
      p_category: category,
      p_details: details.trim(),
    },
  );

  if (rpcError) {
    if (rpcError.message.includes("report rate limit exceeded")) {
      return json(429, { error: "rate_limit_exceeded" });
    }
    if (rpcError.code === "22023") {
      return json(400, { error: "invalid_report" });
    }
    return json(500, { error: "report_submission_failed" });
  }

  return json(201, { ok: true, report_id: reportId });
});
