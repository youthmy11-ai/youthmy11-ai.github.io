import { validateLicenseKeyFormat } from "./checkout.js";

export function isDenoGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-DN-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const ALLOW_ALL_RE = /(?:\bdeno\s+(?:run|test|serve|task)\b[^\r\n]*(?:\s-A\b|--allow-all\b)|permissions\s*:\s*["']inherit["'])/i;
const VERIFY_JWT_FALSE_RE = /verify_jwt\s*=\s*false/i;
const WEBHOOK_SIG_GUARD_RE = /(?:constructEventAsync|crypto\.subtle\.verify|timingSafeEqual|svix-signature|x-hub-signature-256)/i;
const SERVICE_ROLE_RE = /SUPABASE_SERVICE_ROLE_KEY/i;
const WILDCARD_CORS_RE = /Access-Control-Allow-Origin["']?\s*:\s*["']\*["']/i;
const FLOATING_IMPORT_RE = /from\s+["'](?:https?:\/\/(?:esm\.sh|deno\.land)\/[^\s"']*(?:@latest|\/(?!.*@\d)\w+(?:\.ts|\.js)?)|npm:[^\s"']+@latest)["']/i;

export function buildHardenedDenoBlueprintBrowser() {
  return `// Hardened Deno 2 & Supabase Edge Function: Scoped Permissions + verify_jwt + User RLS + Pinned npm: Semver
// supabase/config.toml: [functions.billing-sync] verify_jwt = true
// deno task start: deno run --allow-net=api.stripe.com --allow-env=SUPABASE_URL,SUPABASE_ANON_KEY index.ts
import { createClient } from "npm:@supabase/supabase-js@2.47.10";

const ALLOWED_ORIGINS = new Set(["https://app.acme.io"]);

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin") ?? "";
  const corsOrigin = ALLOWED_ORIGINS.has(origin) ? origin : "https://app.acme.io";
  const authHeader = req.headers.get("Authorization") ?? "";
  const userClient = createClient(
    Deno.env.get("SUPABASE_URL")!,
    Deno.env.get("SUPABASE_ANON_KEY")!,
    { global: { headers: { Authorization: authHeader } } }
  );
  const { data: { user } } = await userClient.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { data } = await userClient.from("invoices").select("id,total_cents");
  return new Response(JSON.stringify(data), {
    headers: { "Access-Control-Allow-Origin": corsOrigin, "Vary": "Origin", "Content-Type": "application/json" },
  });
});`;
}

export function auditDenoCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (ALLOW_ALL_RE.test(raw)) {
    findings.push({
      ruleId: "DN_ALLOW_ALL_SANDBOX_BYPASS",
      severity: "critical",
      title: "Deno executed with `-A` / `--allow-all` or `permissions: 'inherit'`, disabling host sandbox isolation!",
      remediation: "Grant explicit host-scoped `--allow-net=<domains>` and key-scoped `--allow-env=<VARS>` flags.",
    });
  }

  if (VERIFY_JWT_FALSE_RE.test(raw) && !WEBHOOK_SIG_GUARD_RE.test(raw)) {
    findings.push({
      ruleId: "DN_VERIFY_JWT_FALSE_WITHOUT_HMAC_SIGNATURE_GUARD",
      severity: "critical",
      title: "Supabase Edge Function sets `verify_jwt = false` without cryptographic webhook HMAC signature verification!",
      remediation: "Keep `verify_jwt = true` for user APIs, or verify webhook signatures via `crypto.subtle.verify` / `constructEventAsync`.",
    });
  }

  if (SERVICE_ROLE_RE.test(raw) && WILDCARD_CORS_RE.test(raw)) {
    findings.push({
      ruleId: "DN_SERVICE_ROLE_KEY_WITH_WILDCARD_CORS",
      severity: "high",
      title: "Edge Function bypasses Row-Level Security via `SUPABASE_SERVICE_ROLE_KEY` while exposing `Access-Control-Allow-Origin: *`!",
      remediation: "Forward user `Authorization` header to `SUPABASE_ANON_KEY` client so Postgres RLS applies, and pin allowed CORS origins.",
    });
  }

  if (FLOATING_IMPORT_RE.test(raw)) {
    findings.push({
      ruleId: "DN_FLOATING_REMOTE_OR_NPM_LATEST_IMPORT",
      severity: "medium",
      title: "Floating `@latest` or unpinned `esm.sh` / `deno.land` remote import risks cold-start supply-chain mutation!",
      remediation: "Pin exact semver versions (e.g. `npm:@supabase/supabase-js@2.47.10`) and commit `deno.lock`.",
    });
  }

  const penalty = findings.reduce(
    (sum, f) => sum + (f.severity === "critical" ? 32 : f.severity === "high" ? 20 : 15),
    0
  );
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 95 ? "A+" : score >= 85 ? "A" : score >= 70 ? "B" : score >= 50 ? "C" : "F";
  return {
    score,
    grade,
    findings,
    safeBlueprint: buildHardenedDenoBlueprintBrowser(),
  };
}
