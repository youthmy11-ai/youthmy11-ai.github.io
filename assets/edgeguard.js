import { validateLicenseKeyFormat } from "./checkout.js";

export function isEdgeGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-EG-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const VULN_NEXT_VER_RE = /"next"\s*:\s*"[\^~]?(?:12\.|13\.|14\.(?:0|1)\.|14\.2\.(?:[0-9]|1[0-9]|2[0-4])\b|15\.(?:0|1)\.|15\.2\.[0-2]\b)/;
const UNVERIFIED_EDGE_JWT_RE = /(?:jwt\.decode\s*\(|atob\s*\([^\n;]{0,160}?\.split\s*\(\s*['"]\.['"]\s*\))/;
const DOT_INCLUDES_BYPASS_RE = /pathname\.includes\s*\(\s*['"]\.['"]\s*\)/;
const WRANGLER_PLAIN_SECRET_RE = /\[vars\][\s\S]{0,260}?(?:API_KEY|SECRET|PASSWORD|PRIVATE_KEY|DATABASE_URL)\s*=\s*['"][^'"]{8,}['"]/i;
const SELF_FETCH_LOOP_RE = /\bfetch\s*\(\s*(?:req|request)\.url\s*\)/;

export function buildHardenedEdgeBlueprintBrowser() {
  return `// Hardened Next.js >=15.2.3 Edge Middleware (jose.jwtVerify + DAL + Header Scrub)
// package.json: "next": "15.2.4"
import { jwtVerify } from "jose";

export async function middleware(req) {
  if (req.headers.has("x-middleware-subrequest")) {
    return new Response("Forbidden", { status: 403 });
  }
  const secret = new TextEncoder().encode(process.env.AUTH_JWT_SECRET);
  await jwtVerify(req.cookies.get("session")?.value || "", secret, { algorithms: ["HS256"] });
  return NextResponse.next();
}
export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon\\\\.ico).*)"],
};
# wrangler.toml (Secrets stored via \`wrangler secret put\`, CPU capped)
[limits]
cpu_ms = 50`;
}

export function auditEdgeConfigBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?<!:)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (VULN_NEXT_VER_RE.test(raw)) {
    findings.push({
      ruleId: "EG_NEXTJS_CVE_2025_29927_SUBREQUEST_AUTH_BYPASS",
      severity: "critical",
      title: "Unpatched Next.js version (`<14.2.25` / `<15.2.3`) allows `x-middleware-subrequest` header to skip 100% of `middleware.ts` auth (`CVE-2025-29927`)!",
      remediation: "Upgrade Next.js to `>=14.2.25` / `>=15.2.3`, strip external `x-middleware-subrequest` at CDN/WAF, and enforce Data Access Layer (`DAL`) auth.",
    });
  }

  if (UNVERIFIED_EDGE_JWT_RE.test(active)) {
    findings.push({
      ruleId: "EG_UNVERIFIED_JWT_DECODE_IN_EDGE_MIDDLEWARE",
      severity: "critical",
      title: "Edge middleware parses JWT payload via `atob()` / `jwt.decode()` without signature verification — forged cookies bypass auth!",
      remediation: "Verify signatures cryptographically on Edge using WebCrypto `jose.jwtVerify()`.",
    });
  }

  if (WRANGLER_PLAIN_SECRET_RE.test(raw)) {
    findings.push({
      ruleId: "EG_WRANGLER_TOML_PLAINTEXT_SECRET_VARS",
      severity: "critical",
      title: "Plaintext credential (`API_KEY` / `SECRET` / `DATABASE_URL`) committed under `[vars]` in `wrangler.toml`!",
      remediation: "Remove secrets from `wrangler.toml` and upload encrypted bindings via `npx wrangler secret put`.",
    });
  }

  if (DOT_INCLUDES_BYPASS_RE.test(active)) {
    findings.push({
      ruleId: "EG_DOT_INCLUDES_STATIC_MATCHER_AUTH_BYPASS",
      severity: "high",
      title: "`pathname.includes('.')` static-file shortcut skips auth on versioned or JSON API routes (`/api/v1.2/users`, `/admin/export.json`)!",
      remediation: "Use explicit `config.matcher` excluding only `_next/static`, `_next/image`, and exact public extensions.",
    });
  }

  if (SELF_FETCH_LOOP_RE.test(active)) {
    findings.push({
      ruleId: "EG_RECURSIVE_WORKER_SELF_FETCH_BILLING_LOOP",
      severity: "medium",
      title: "Unbounded `fetch(req.url)` inside Edge handler risks recursive subrequest amplification & runaway Worker CPU bills",
      remediation: "Configure `[limits] cpu_ms = 50` in `wrangler.toml` and guard internal subrequests.",
    });
  }

  const weights = { critical: 35, high: 18, medium: 10 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    findings,
    hardenedEdge: buildHardenedEdgeBlueprintBrowser(),
  };
}
