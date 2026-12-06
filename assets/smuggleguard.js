import { validateLicenseKeyFormat } from "./checkout.js";

export function isSmuggleGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-SG-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const HTTP10_UPSTREAM_DOWNGRADE_RE = /(?:proxy_http_version\s+1\.0\b|http10_backend|protocol\s*:\s*['"`]http\/1\.0['"`])/i;
const LAX_HTTP_PARSER_RE = /(?:insecureHTTPParser\s*:\s*true|--insecure-http-parser|ignore_invalid_headers\s+off|underscores_in_headers\s+on|drop_invalid_header_fields\s*[:=]\s*false)/i;
const NAIVE_CHUNKED_MATCH_RE = /headers\[['"`]transfer-encoding['"`]\]\s*===\s*['"`]chunked['"`]/i;
const EXCESS_KEEPALIVE_RE = /keepAliveTimeout\s*:\s*(?:[6-9]\d{4}|\d{6,})/i;

export function buildHardenedSmuggleBlueprintBrowser() {
  return `// Hardened RFC 9112 §6.3 Framing Guard (proxy_http_version 1.1 + Strict Parser + Dual TE+CL Reject)
import http from "node:http";

export const hardenedServer = http.createServer(
  {
    insecureHTTPParser: false,
    uniqueHeaders: ["content-length", "transfer-encoding", "host"],
    headersTimeout: 10000,
    requestTimeout: 15000,
    keepAliveTimeout: 5000,
  },
  (req, res) => {
    if (req.headers["transfer-encoding"] !== undefined && req.headers["content-length"] !== undefined) {
      res.writeHead(400, { Connection: "close" });
      return res.end("RFC 9112 §6.3: Ambiguous Transfer-Encoding + Content-Length rejected");
    }
    res.end("OK");
  }
);`;
}

export function auditSmuggleCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (HTTP10_UPSTREAM_DOWNGRADE_RE.test(active)) {
    findings.push({
      ruleId: "SG_HTTP10_UPSTREAM_DOWNGRADE_DESYNC",
      severity: "critical",
      title: "Reverse proxy downgrades upstream connections to `HTTP/1.0` (`CL.TE` / `H2.CL` Request Smuggling Desync across pooled sockets)!",
      remediation: "Enforce end-to-end HTTP/2 or explicit `proxy_http_version 1.1` with cleared `Connection` headers on all upstream pools.",
    });
  }

  if (LAX_HTTP_PARSER_RE.test(active)) {
    findings.push({
      ruleId: "SG_LAX_HTTP_HEADER_PARSER_ENABLED",
      severity: "critical",
      title: "Lax HTTP header parser enabled (`insecureHTTPParser: true` / `ignore_invalid_headers off` / `underscores_in_headers on`)!",
      remediation: "Keep `insecureHTTPParser: false`, `ignore_invalid_headers on`, `underscores_in_headers off`, and ALB `drop_invalid_header_fields = true`.",
    });
  }

  if (NAIVE_CHUNKED_MATCH_RE.test(active)) {
    findings.push({
      ruleId: "SG_NAIVE_TRANSFER_ENCODING_EXACT_MATCH_BYPASS",
      severity: "high",
      title: "Exact `=== 'chunked'` check misses obfuscated `Transfer-Encoding` (`xchunked` / tab-prefixed) & dual `TE`+`CL` smuggling!",
      remediation: "Reject any request carrying both `Transfer-Encoding` and `Content-Length` (`RFC 9112 §6.3`) with `400` + `Connection: close`.",
    });
  }

  if (EXCESS_KEEPALIVE_RE.test(active)) {
    findings.push({
      ruleId: "SG_EXCESSIVE_UPSTREAM_KEEPALIVE_DESYNC_WINDOW",
      severity: "medium",
      title: "Excessive `keepAliveTimeout` (`>=60s`) widens poisoned upstream socket reuse window!",
      remediation: "Bound `keepAliveTimeout` to `5000ms` and enforce strict `headersTimeout` + `requestTimeout`.",
    });
  }

  const weights = { critical: 35, high: 20, medium: 15 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    findings,
    hardenedSmuggle: buildHardenedSmuggleBlueprintBrowser(),
  };
}
