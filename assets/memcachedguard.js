import { validateLicenseKeyFormat } from "./checkout.js";

export function isMemcachedGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-MC-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const UDP_OR_PUBLIC_BIND_RE = /(?:-U\s+(?:[1-9]\d*)\b|-l\s+0\.0\.0\.0\b|OPTIONS\s*=\s*['"][^'"]*(?:-U\s+[1-9]|-l\s+0\.0\.0\.0))/i;
const MEMCACHED_CONTEXT_RE = /(?:-p\s+11211\b|memcached\b|-m\s+\d+\b)/i;
const SASL_ENABLED_RE = /(?:^\s*-S\b|\s-S\b|--enable-sasl\b)/m;
const TLS_ENABLED_RE = /(?:^\s*-Z\b|\s-Z\b|--enable-ssl\b|ssl_chain_cert\s*=)/m;
const DISABLE_FLUSH_ALL_RE = /disable_flush_all\b/i;

export function buildHardenedMemcachedBlueprintBrowser() {
  return `# /etc/memcached.conf + systemd OPTIONS (HARDENED)
-p 11211
-U 0
-l 127.0.0.1
-S
-Z
-o ssl_chain_cert=/etc/memcached/tls/fullchain.pem,ssl_key=/etc/memcached/tls/privkey.pem
-o disable_flush_all
-u memcache
-m 4096`;
}

export function auditMemcachedCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];
  const isMc = MEMCACHED_CONTEXT_RE.test(raw);

  if (UDP_OR_PUBLIC_BIND_RE.test(raw)) {
    findings.push({
      ruleId: "MC_MEMCACHED_UDP_11211_AMPLIFICATION_OR_ANY_BIND",
      severity: "critical",
      title: "Memcached binds `-l 0.0.0.0` or enables non-zero UDP (`-U 11211`), exposing 51,000x DDoS amplification & cache dumps!",
      remediation: "Explicitly disable UDP with `-U 0` and bind `-l 127.0.0.1` (or an isolated private VPC interface).",
    });
  }

  if (isMc && !SASL_ENABLED_RE.test(raw)) {
    findings.push({
      ruleId: "MC_MISSING_SASL_AUTHENTICATION_ENFORCEMENT",
      severity: "critical",
      title: "Memcached config omits `-S` (`--enable-sasl`), leaving cached session tokens & PII readable via `lru_crawler metadump`!",
      remediation: "Enable binary SASL authentication (`-S`) so unauthenticated clients cannot read or poison cached keys.",
    });
  }

  if (isMc && !TLS_ENABLED_RE.test(raw)) {
    findings.push({
      ruleId: "MC_UNENCRYPTED_CACHE_TRAFFIC_MISSING_TLS_SSL",
      severity: "high",
      title: "Memcached omits `-Z` (`ssl_chain_cert` / `ssl_key`), transmitting session cookies & auth caches in cleartext TCP!",
      remediation: "Enable TLS (`-Z -o ssl_chain_cert=...,ssl_key=...`) for all cross-node Memcached traffic.",
    });
  }

  if (isMc && !DISABLE_FLUSH_ALL_RE.test(raw)) {
    findings.push({
      ruleId: "MC_DANGEROUS_FLUSH_ALL_AND_DEBUG_STATS_ENABLED",
      severity: "medium",
      title: "Memcached leaves `flush_all` enabled (`-o disable_flush_all` missing), risking instant cache-stampede database outages!",
      remediation: "Pass `-o disable_flush_all` in production so SSRF or stray clients cannot evict the entire hot cache.",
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
    safeBlueprint: buildHardenedMemcachedBlueprintBrowser(),
  };
}
