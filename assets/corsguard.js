import { validateLicenseKeyFormat } from "./checkout.js";

export function isCorsGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-CR-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const ORIGIN_REFLECT_RE =
  /(?:Access-Control-Allow-Origin['"\s:,]+(?:req\.headers\.origin|\$http_origin|request\.headers\.get\(['"]origin['"]\))|origin:\s*true\b|allow_origins\s*=\s*\[\s*['"]\*['"]\s*\])/i;
const CRED_TRUE_RE =
  /(?:Access-Control-Allow-Credentials['"\s:,]+true|credentials\s*:\s*true|allow_credentials\s*=\s*True)/i;
const WEAK_SUFFIX_RE =
  /\b(?:origin|req\.headers\.origin)\s*\.\s*(?:endsWith|startsWith|includes|indexOf)\s*\(\s*['"][^'"]+['"]\s*\)/i;
const NULL_ORIGIN_RE = /(?:Access-Control-Allow-Origin['"\s:,]+null\b|origin\s*===?\s*['"]null['"])/i;
const DYNAMIC_ACAO_RE = /Access-Control-Allow-Origin/i;
const STATIC_WILDCARD_ONLY_RE = /Access-Control-Allow-Origin['"\s:,]+\*/i;
const VARY_ORIGIN_RE =
  /(?:Vary['"\s:,]+[^;\n]*\bOrigin\b|append\(\s*['"]Vary['"]\s*,\s*['"]Origin['"]\s*\))/i;
const MAX_AGE_RE = /(?:Access-Control-Max-Age|maxAge|max_age)/i;

export function buildHardenedCorsMiddlewareBrowser() {
  return `const ALLOWED_ORIGINS = new Set([
  "https://app.acme.io",
  "https://admin.acme.io",
]);

export function applyStrictCors(req, res) {
  const origin = String(req.headers.origin || "");
  res.append("Vary", "Origin");
  if (ALLOWED_ORIGINS.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-CSRF-Token");
    res.setHeader("Access-Control-Max-Age", "86400");
  }
}`;
}

export function auditCorsConfigBrowser(rawText) {
  const active = String(rawText || "")
    .split(/\r?\n/)
    .filter((ln) => {
      const s = ln.trim();
      return !s.startsWith("//") && !s.startsWith("#");
    })
    .join("\n");

  const findings = [];
  const hasCreds = CRED_TRUE_RE.test(active);

  if (ORIGIN_REFLECT_RE.test(active) && hasCreds) {
    findings.push({
      ruleId: "CORS_ARBITRARY_ORIGIN_CREDENTIAL_REFLECTION",
      severity: "critical",
      title: "Arbitrary `Origin` reflection paired with `Allow-Credentials: true` enables cross-site account takeover!",
      remediation: "Match incoming `Origin` against an immutable `Set` of exact `https://host` origins.",
    });
  }

  if (WEAK_SUFFIX_RE.test(active)) {
    findings.push({
      ruleId: "CORS_UNANCHORED_SUBDOMAIN_PREFIX_SUFFIX_BYPASS",
      severity: "critical",
      title: "Unanchored `.endsWith()` / `.startsWith()` / `.includes()` check allows `https://evilacme.io` bypass!",
      remediation: "Parse `new URL(origin)` and verify exact `url.origin` membership in a strict `Set`.",
    });
  }

  if (NULL_ORIGIN_RE.test(active)) {
    findings.push({
      ruleId: "CORS_SANDBOXED_NULL_ORIGIN_ALLOWED",
      severity: "critical",
      title: "`Access-Control-Allow-Origin: null` is exploitable from any attacker site via `<iframe sandbox='allow-scripts'>`!",
      remediation: "Reject `Origin: null` on all authenticated APIs.",
    });
  }

  if (DYNAMIC_ACAO_RE.test(active) && !STATIC_WILDCARD_ONLY_RE.test(active) && !VARY_ORIGIN_RE.test(active)) {
    findings.push({
      ruleId: "CORS_MISSING_VARY_ORIGIN_CACHE_POISONING",
      severity: "high",
      title: "Dynamic `Access-Control-Allow-Origin` omits `Vary: Origin`, risking CDN cross-origin cache poisoning",
      remediation: "Always send `Vary: Origin` whenever `Access-Control-Allow-Origin` varies by request.",
    });
  }

  if (DYNAMIC_ACAO_RE.test(active) && !MAX_AGE_RE.test(active)) {
    findings.push({
      ruleId: "CORS_MISSING_PREFLIGHT_MAX_AGE_RTT_TAX",
      severity: "medium",
      title: "Missing `Access-Control-Max-Age` triggers uncached `OPTIONS` preflight latency on every API request",
      remediation: "Add `Access-Control-Max-Age: 86400` to cache preflights for 24 hours.",
    });
  }

  const weights = { critical: 34, high: 18, medium: 10 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    findings,
    hardenedCorsCode: buildHardenedCorsMiddlewareBrowser(),
  };
}

function andFalseGuard(v) {
  return Boolean(v);
}
