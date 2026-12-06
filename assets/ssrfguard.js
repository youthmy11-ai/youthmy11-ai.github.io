import { validateLicenseKeyFormat } from "./checkout.js";

export function isSsrfGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-SF-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const NAIVE_BLOCKLIST_RE = /(?:includes|indexOf|startsWith)\s*\(\s*['"](?:localhost|127\.0\.0\.1|169\.254)/i;
const FETCH_OR_HTTP_RE = /\b(?:fetch|axios\.get|axios\.post|requests\.get|requests\.post|httpx\.get)\s*\(/i;
const REDIRECT_LOCKED_RE = /(?:redirect\s*:\s*['"](?:error|manual)['"]|allow_redirects\s*=\s*False|follow_redirects\s*=\s*False|maxRedirects\s*:\s*0)/i;
const PINNED_LOOKUP_RE = /(?:ipaddr\.process|ipaddress\.ip_address|connect\s*:\s*\{\s*lookup)/i;
const TIMEOUT_GUARD_RE = /(?:AbortSignal\.timeout|timeout\s*[:=])/i;
const IMDS_OR_WEIRD_IP_RE = /(?:169\.254\.169\.254|metadata\.google\.internal|\[::ffff:|0x7f000001|\b2130706433\b|\[::1\])/i;

export function buildHardenedSsrfDispatcherBrowser() {
  return `// Hardened Socket-Pinned Outbound Webhook Dispatcher (Zero DNS Rebinding + Zero 302 Leak)
import dns from "node:dns/promises";
import ipaddr from "ipaddr.js";
import { Agent } from "undici";

export async function safeOutboundFetch(rawUrl, init = {}) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "https:") throw new Error("Only HTTPS outbound webhooks permitted");

  const records = await dns.lookup(parsed.hostname, { all: true });
  for (const r of records) {
    const addr = ipaddr.process(r.address);
    if (addr.range() !== "unicast") {
      throw new Error(\`Blocked non-public IP range (\${addr.range()}): \${r.address}\`);
    }
  }
  const pinnedIp = records[0].address;
  const dispatcher = new Agent({
    connect: { lookup: (_host, _opts, cb) => cb(null, pinnedIp, records[0].family) },
  });
  return fetch(parsed.toString(), {
    ...init,
    redirect: "error",
    signal: AbortSignal.timeout(5000),
    dispatcher,
  });
}`;
}

export function auditSsrfCodeBrowser(rawText) {
  const active = String(rawText || "")
    .split(/\r?\n/)
    .filter((ln) => {
      const s = ln.trim();
      return !s.startsWith("//") && !s.startsWith("#");
    })
    .map((ln) => ln.replace(/(?<!:)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (NAIVE_BLOCKLIST_RE.test(active)) {
    findings.push({
      ruleId: "SSRF_NAIVE_STRING_BLOCKLIST_BYPASS",
      severity: "critical",
      title: "String `.includes('127.0.0.1')` blocklist is trivially bypassed via `[::ffff:127.0.0.1]`, decimal `2130706433`, octal `0177.0.0.1` & `169.254.169.254`!",
      remediation: "Resolve DNS first, normalize IPv4-mapped IPv6 via `ipaddr.process()` / `ipaddress.ip_address()`, and require strictly public `unicast` ranges.",
    });
  }

  if (IMDS_OR_WEIRD_IP_RE.test(active)) {
    findings.push({
      ruleId: "SSRF_CLOUD_IMDS_OR_MAPPED_LOOPBACK_PAYLOAD",
      severity: "critical",
      title: "Cloud metadata (`169.254.169.254` / `metadata.google.internal`) or obfuscated loopback literal detected",
      remediation: "Block link-local `169.254.0.0/16`, RFC1918, loopback, and enforce AWS EC2 IMDSv2 (`HttpTokens: required`).",
    });
  }

  if (FETCH_OR_HTTP_RE.test(active) && !REDIRECT_LOCKED_RE.test(active)) {
    findings.push({
      ruleId: "SSRF_OPEN_302_REDIRECT_INTERNAL_PIVOT",
      severity: "critical",
      title: "Outbound HTTP client follows `301/302` redirects by default — attacker URL can validate cleanly then 302-redirect to `http://169.254.169.254`!",
      remediation: "Set `redirect: 'error'` (or `allow_redirects=False`) on all user-supplied URL fetches.",
    });
  }

  if (FETCH_OR_HTTP_RE.test(active) && !PINNED_LOOKUP_RE.test(active)) {
    findings.push({
      ruleId: "SSRF_TOCTOU_DNS_REBINDING_UNPINNED_SOCKET",
      severity: "high",
      title: "Unpinned socket DNS resolution allows Time-of-Check-to-Time-of-Use (`TTL=0`) DNS rebinding into private VPCs",
      remediation: "Pin the pre-validated IP directly inside the HTTP `Agent` / `PoolManager` custom `lookup` callback.",
    });
  }

  if (FETCH_OR_HTTP_RE.test(active) && !TIMEOUT_GUARD_RE.test(active)) {
    findings.push({
      ruleId: "SSRF_MISSING_ABORT_TIMEOUT_TARPIT_DOS",
      severity: "medium",
      title: "Outbound fetch omits strict timeout (`AbortSignal.timeout`), enabling slowloris worker-pool exhaustion",
      remediation: "Enforce `AbortSignal.timeout(5000)` and cap response body bytes.",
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
    hardenedDispatcher: buildHardenedSsrfDispatcherBrowser(),
  };
}
