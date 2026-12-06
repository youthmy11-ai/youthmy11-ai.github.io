import { validateLicenseKeyFormat } from "./checkout.js";

export function isCsrfGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-CS-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const SAMESITE_NONE_RE = /sameSite\s*:\s*['"]none['"]|SameSite=None/i;
const ORIGIN_CSRF_GUARD_RE = /(?:verifyRequestOrigin|csrfProtection|validateCsrfToken)/i;
const WILDCARD_SERVER_ACTIONS_RE = /allowedOrigins\s*:\s*\[[^\]]*\*\./i;
const INSECURE_COOKIE_FLAGS_RE = /(?:httpOnly\s*:\s*false|secure\s*:\s*false)/i;
const STATE_MUTATING_GET_RE = /\b(?:app|router)\.get\s*\(\s*['"][^'"]*(?:delete|transfer|logout|upgrade|revoke|grant|reset)[^'"]*['"]/i;
const COOKIE_SET_RE = /\b(?:res\.cookie|cookies\(\)\.set|Set-Cookie)\b/;
const HOST_PREFIX_RE = /__Host-/;

export function buildHardenedCsrfBlueprintBrowser() {
  return `// Hardened Session Cookie & Origin-Verified Mutation Route (__Host- Prefix + SameSite=Strict + Exact Origin)
export const nextConfig = {
  experimental: {
    serverActions: { allowedOrigins: ["app.acme.io"] },
  },
};

res.cookie("__Host-session", token, {
  httpOnly: true,
  secure: true,
  sameSite: "strict",
  path: "/",
});

app.post("/api/account/delete", async (req, res) => {
  if (!verifyRequestOrigin(req.headers.origin, ["https://app.acme.io"])) {
    return res.status(403).json({ error: "CSRF Origin mismatch" });
  }
  await deleteTenantAccount(req.user.id);
  res.json({ deleted: true });
});`;
}

export function auditCsrfCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?<!:)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (SAMESITE_NONE_RE.test(active) && !ORIGIN_CSRF_GUARD_RE.test(active)) {
    findings.push({
      ruleId: "CS_SAMESITE_NONE_WITHOUT_ORIGIN_OR_CSRF_TOKEN",
      severity: "critical",
      title: "Session cookie sets `SameSite=None` without `Origin` verification or anti-CSRF token — cross-site state-mutation takeover!",
      remediation: "Use `sameSite: 'strict'` (or `'lax'`) and enforce strict `Origin` header verification on all `POST/PUT/PATCH/DELETE` routes.",
    });
  }

  if (WILDCARD_SERVER_ACTIONS_RE.test(active)) {
    findings.push({
      ruleId: "CS_WILDCARD_SERVER_ACTIONS_ALLOWED_ORIGINS",
      severity: "critical",
      title: "Next.js `serverActions.allowedOrigins` permits wildcard subdomains (`*.vercel.app` / `*.acme.io`) — preview/tenant subdomain CSRF!",
      remediation: "Pin `serverActions.allowedOrigins` exclusively to exact production hostnames (`['app.acme.io']`).",
    });
  }

  if (INSECURE_COOKIE_FLAGS_RE.test(active)) {
    findings.push({
      ruleId: "CS_SESSION_COOKIE_HTTPONLY_OR_SECURE_DISABLED",
      severity: "critical",
      title: "Authentication cookie disables `httpOnly` or `secure` — exposes session token to DOM XSS theft and HTTP downgrade!",
      remediation: "Always set `httpOnly: true, secure: true, path: '/'` on session cookies.",
    });
  }

  if (STATE_MUTATING_GET_RE.test(active)) {
    findings.push({
      ruleId: "CS_STATE_MUTATING_GET_ROUTE",
      severity: "high",
      title: "State-mutating action (`delete`/`transfer`/`logout`/`revoke`) exposed on HTTP `GET` — bypasses `SameSite=Lax` via top-level navigation!",
      remediation: "Move all state-mutating operations to `POST`/`DELETE` routes protected by `Origin` + CSRF verification.",
    });
  }

  if (COOKIE_SET_RE.test(active) && !HOST_PREFIX_RE.test(active)) {
    findings.push({
      ruleId: "CS_MISSING_HOST_COOKIE_PREFIX",
      severity: "medium",
      title: "Session cookie omits RFC 6265bis `__Host-` prefix — vulnerable to sibling-subdomain cookie tossing / session fixation",
      remediation: "Name session cookies `__Host-session` with `secure: true, path: '/'` and no `domain` attribute.",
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
    hardenedCsrf: buildHardenedCsrfBlueprintBrowser(),
  };
}
