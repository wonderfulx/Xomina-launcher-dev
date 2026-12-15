import { createClient } from "npm:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
};

const MILLIDA_PROFILE_URL = "https://api.millida.net/v2/users/me";
const MAX_BODY_BYTES = 8192;
const MAX_IDENTITY_BYTES = 16384;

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

// The launcher keeps Millida JWTs in its native vault. The API validates the
// signature and expiry; only after that succeeds do we read the signed sub claim
// as the stable external identity. Never trust a decoded claim by itself.
async function resolveMillidaSubject(token: string): Promise<string | null> {
  let response: Response;
  try {
    response = await fetch(MILLIDA_PROFILE_URL, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: "application/json",
      },
      redirect: "error",
      signal: AbortSignal.timeout(8000),
    });
  } catch {
    return null;
  }

  if (!response.ok) return null;
  const declaredLength = Number(response.headers.get("content-length") ?? "0");
  if (declaredLength > MAX_IDENTITY_BYTES) return null;

  let raw: string;
  try {
    raw = await response.text();
  } catch {
    return null;
  }
  if (new TextEncoder().encode(raw).byteLength > MAX_IDENTITY_BYTES) return null;

  try {
    JSON.parse(raw);
    const payloadPart = token.split(".")[1];
    if (!payloadPart || payloadPart.length > 8192) return null;
    const base64 = payloadPart.replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, "=");
    const claims = JSON.parse(atob(padded)) as Record<string, unknown>;
    const subject = claims.sub;
    return typeof subject === "string" && subject.length >= 1 && subject.length <= 200
      ? subject
      : null;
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
  if (new TextEncoder().encode(rawBody).byteLength > MAX_BODY_BYTES) {
    return json(413, { error: "payload_too_large" });
  }

  let payload: unknown;
  try {
    payload = JSON.parse(rawBody);
  } catch {
    return json(400, { error: "invalid_json" });
  }

  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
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

  const reporterSubject = await resolveMillidaSubject(match[1]);
  if (!reporterSubject) {
    return json(401, { error: "unauthorized" });
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const secretKey = configuredKey(
    "SUPABASE_SECRET_KEYS",
    "SUPABASE_SERVICE_ROLE_KEY",
  );

  if (!supabaseUrl || !secretKey) {
    return json(503, { error: "service_unavailable" });
  }

  // The privileged key is used only server-side, after Millida validates the
  // bearer token. It is never returned to the caller or embedded in the launcher.
  const adminClient = createClient(supabaseUrl, secretKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  const { data: reportId, error: rpcError } = await adminClient.rpc(
    "submit_millida_moderation_report",
    {
      p_reporter_subject: reporterSubject,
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
