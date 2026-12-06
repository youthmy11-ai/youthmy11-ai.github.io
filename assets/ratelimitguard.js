import { validateLicenseKeyFormat } from "./checkout.js";

export function isRateLimitGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-RT-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const XFF_OR_PERMISSIVE_PROXY_RE = /(?:trust\s+proxy["']\s*,\s*true\b|["']x-forwarded-for["'][^\n]*\.split\s*\(\s*["'],["']\s*\)\s*\[\s*0\s*\])/i;
const EXPLICIT_MEMORY_STORE_RE = /(?:\bMemoryStore\b|new\s+Map\s*\(\s*\))/;
const DISTRIBUTED_STORE_RE = /(?:\bRedisStore\b|\bUpstash\b|Ratelimit\.slidingWindow|\bstore\s*:)/i;
const AUTH_OTP_ROUTE_RE = /(?:verify-otp|\/login\b|\/otp\b|forgot-password|reset-password)/i;
const COMPOSITE_PRINCIPAL_KEY_RE = /(?:keyGenerator\s*:[^\n;]*(?:\bemail\b|\buserId\b|\busername\b|\bphone\b|\baccountId\b)|\.limit\s*\([^\n)]*(?:\bemail\b|\buserId\b|\busername\b|\bphone\b))/i;
const FAIL_OPEN_OR_NO_DRAFT_RE = /(?:passOnStoreError\s*:\s*true\b|skipFailedRequests\s*:\s*true\b|standardHeaders\s*:\s*false\b)/i;

export function buildHardenedRateLimitBlueprintBrowser() {
  return `// Hardened Distributed Redis Token-Bucket + Composite Account/IP OTP Lockout (IETF draft-7)
import { rateLimit, ipKeyGenerator } from "express-rate-limit";
import { RedisStore } from "rate-limit-redis";

app.set("trust proxy", 1);

const otpIpAndAccountLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  limit: 5,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  passOnStoreError: false,
  store: new RedisStore({ sendCommand: (...args) => redisClient.sendCommand(args) }),
  keyGenerator: (req) => \`\${ipKeyGenerator(req.ip)}:\${String(req.body?.email || "").toLowerCase().trim()}\`,
});

app.post("/api/auth/verify-otp", otpIpAndAccountLimiter, async (req, res) => {
  const ok = await verifyOtpCodeStrict(req.body.email, req.body.code);
  res.json({ ok });
});`;
}

export function auditRateLimitCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?<!:)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (XFF_OR_PERMISSIVE_PROXY_RE.test(active)) {
    findings.push({
      ruleId: "RT_TRUST_PROXY_OR_XFF_SPOOF_BYPASS",
      severity: "critical",
      title: "`trust proxy: true` or leftmost `x-forwarded-for.split(',')[0]` rate-limit key — attackers spoof random IPs on every request!",
      remediation: "Set exact reverse-proxy hop count (`app.set('trust proxy', 1)`), use `CF-Connecting-IP` / rightmost trusted hop, and wrap IPv6 subnets via `ipKeyGenerator(req.ip, 56)`.",
    });
  }

  if (EXPLICIT_MEMORY_STORE_RE.test(active) || (/\brateLimit\s*\(\s*\{/.test(active) && !DISTRIBUTED_STORE_RE.test(active))) {
    findings.push({
      ruleId: "RT_IN_MEMORY_STORE_MULTI_REPLICA_BYPASS",
      severity: "high",
      title: "Process-local in-memory rate-limit store detected — multiplies attacker quota across `N` pods/workers and wipes counters on cold start!",
      remediation: "Back rate limiters with atomic Redis Lua scripts (`rate-limit-redis`), `@upstash/ratelimit`, or Cloudflare Durable Objects.",
    });
  }

  if (AUTH_OTP_ROUTE_RE.test(active) && !COMPOSITE_PRINCIPAL_KEY_RE.test(active)) {
    findings.push({
      ruleId: "RT_OTP_LOGIN_IP_ONLY_KEY_MISSING_PRINCIPAL",
      severity: "critical",
      title: "OTP / login endpoint rate-limited only by IP without target `email`/`userId` key — rotating proxy botnets brute-force 6-digit OTPs!",
      remediation: "Enforce dual-bucket lockout keyed on both `ipKeyGenerator(req.ip)` AND normalized target principal (`email` / `userId`) with exponential account cooldown.",
    });
  }

  if (FAIL_OPEN_OR_NO_DRAFT_RE.test(active)) {
    findings.push({
      ruleId: "RT_FAIL_OPEN_OR_MISSING_RETRY_AFTER_HEADERS",
      severity: "high",
      title: "`passOnStoreError: true` / `skipFailedRequests: true` fail-open auth limiter or `standardHeaders: false` omitting `Retry-After`!",
      remediation: "Fail closed (`passOnStoreError: false`) on authentication/OTP endpoints and emit IETF `standardHeaders: 'draft-7'` (`RateLimit` + `Retry-After`).",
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
    hardenedRateLimit: buildHardenedRateLimitBlueprintBrowser(),
  };
}
