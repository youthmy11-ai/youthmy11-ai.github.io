import { validateLicenseKeyFormat } from "./checkout.js";

export function isRedirectGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-RD-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const UNVALIDATED_REDIRECT_RE = /\b(?:res\.redirect|NextResponse\.redirect|redirect)\s*\([^)]*(?:req\.(?:query|body|params)|searchParams\.get)/i;
const NAIVE_SINGLE_SLASH_CHECK_RE = /\.startsWith\s*\(\s*["']\/["']\s*\)/;
const DOUBLE_SLASH_GUARD_RE = /startsWith\s*\(\s*["']\/\/["']\s*\)/;
const HOST_HEADER_LINK_POISON_RE = /(?:req\.headers(?:\.host|\[\s*["'](?:x-forwarded-host|host)["']\s*\])|request\.headers\.get\s*\(\s*["'](?:x-forwarded-host|host)["']\s*\))/i;
const CLIENT_LOCATION_XSS_RE = /\b(?:window\.)?location\.(?:href|assign|replace)\s*(?:=|\()\s*(?:req\.|params\.get|searchParams\.get)/i;

export function buildHardenedRedirectBlueprintBrowser() {
  return `// Hardened Same-Origin Path Validator & Pinned APP_ORIGIN Reset Builder
const APP_ORIGIN = "https://app.acme.io";

export function resolveSafeInternalPath(rawNext: string | null): string {
  const candidate = String(rawNext || "/dashboard").trim();
  if (!candidate.startsWith("/") || candidate.startsWith("//") || candidate.includes("\\\\")) {
    return "/dashboard";
  }
  const parsed = new URL(candidate, APP_ORIGIN);
  return parsed.origin === APP_ORIGIN ? \`\${parsed.pathname}\${parsed.search}\` : "/dashboard";
}

const resetLink = \`\${APP_ORIGIN}/reset?token=\${encodeURIComponent(tok)}\`;`;
}

export function auditRedirectCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (UNVALIDATED_REDIRECT_RE.test(active)) {
    findings.push({
      ruleId: "RD_UNVALIDATED_QUERY_REDIRECT_PHISHING_OR_TOKEN_LEAK",
      severity: "critical",
      title: "User query parameter passed directly to `res.redirect` / `NextResponse.redirect` — Open Redirect phishing & OAuth code leak!",
      remediation: "Resolve redirects against a fixed `APP_ORIGIN` via `new URL(candidate, APP_ORIGIN)` and verify `parsed.origin === APP_ORIGIN`.",
    });
  }

  if (NAIVE_SINGLE_SLASH_CHECK_RE.test(active) && !DOUBLE_SLASH_GUARD_RE.test(active)) {
    findings.push({
      ruleId: "RD_PROTOCOL_RELATIVE_DOUBLE_SLASH_OR_BACKSLASH_BYPASS",
      severity: "high",
      title: "`startsWith('/')` check omits `!startsWith('//')` & backslash guard — `//evil.com` and `/\\evil.com` bypass relative-path checks!",
      remediation: "Explicitly reject `candidate.startsWith('//')` and `candidate.includes('\\\\')` before constructing same-origin URLs.",
    });
  }

  if (HOST_HEADER_LINK_POISON_RE.test(active)) {
    findings.push({
      ruleId: "RD_HOST_HEADER_PASSWORD_RESET_LINK_POISONING",
      severity: "critical",
      title: "Security/reset URL built from `req.headers.host` or `x-forwarded-host` — Host-Header Poisoning steals password-reset & magic-link tokens!",
      remediation: "Always build password-reset, OAuth callback, and webhook URLs from an immutable server config constant (`process.env.APP_ORIGIN`).",
    });
  }

  if (CLIENT_LOCATION_XSS_RE.test(active)) {
    findings.push({
      ruleId: "RD_JAVASCRIPT_OR_DATA_URI_CLIENT_REDIRECT_XSS",
      severity: "high",
      title: "Query parameter assigned directly to `location.href` / `location.assign` — `javascript:` URI execution causes DOM XSS!",
      remediation: "Restrict client-side redirects to relative `/path` routes or verify `parsed.protocol === 'https:'` against an origin allowlist.",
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
    hardenedRedirect: buildHardenedRedirectBlueprintBrowser(),
  };
}
