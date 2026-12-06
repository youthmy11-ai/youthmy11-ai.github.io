import { validateLicenseKeyFormat } from "./checkout.js";

export function isHeaderGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-HG-") || upper.startsWith("FS-PRO-BUNDLE-");
}

export async function computeSriSha384Browser(assetText) {
  const bytes = new TextEncoder().encode(String(assetText ?? ""));
  const digest = await globalThis.crypto.subtle.digest("SHA-384", bytes);
  const arr = new Uint8Array(digest);
  let bin = "";
  for (let i = 0; i < arr.length; i += 1) bin += String.fromCharCode(arr[i]);
  return `sha384-${btoa(bin)}`;
}

export function parseCspDirectivesBrowser(cspValue) {
  const directives = {};
  for (const chunk of String(cspValue || "").split(";")) {
    const part = chunk.trim();
    if (!part) continue;
    const toks = part.split(/\s+/);
    directives[toks[0].toLowerCase()] = toks.slice(1);
  }
  return directives;
}

function scoreToGrade(score) {
  if (score >= 95) return "A+";
  if (score >= 85) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 45) return "D";
  return "F";
}

function parseRawHeaders(rawText) {
  const headers = {};
  const stripped = String(rawText || "").trim();
  if (stripped && !stripped.includes(":") && (stripped.includes("default-src") || stripped.includes("script-src"))) {
    headers["content-security-policy"] = stripped;
    return headers;
  }
  for (const rawLine of stripped.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || /^HTTP\//i.test(line)) continue;
    const idx = line.indexOf(":");
    if (idx > 0) {
      const k = line.slice(0, idx).trim().toLowerCase();
      const v = line.slice(idx + 1).trim();
      headers[k] = headers[k] ? `${headers[k]}; ${v}` : v;
    }
  }
  return headers;
}

export function auditHttpHeadersBrowser(rawHeadersText, targetLabel = "https://app.example.com") {
  const hdrs = parseRawHeaders(rawHeadersText);
  const findings = [];
  const cspRaw = hdrs["content-security-policy"] || "";
  const cspMap = cspRaw ? parseCspDirectivesBrowser(cspRaw) : {};

  if (!cspRaw) {
    findings.push({
      severity: "HIGH",
      code: "MISSING_CSP",
      header: "Content-Security-Policy",
      detail: "No Content-Security-Policy header present.",
      remediation: "Deploy a restrictive CSP with default-src 'self'; object-src 'none'; base-uri 'self'.",
    });
  } else {
    const scriptSrc = cspMap["script-src"] || cspMap["default-src"] || [];
    const low = scriptSrc.map((s) => s.toLowerCase());
    if (low.includes("'unsafe-inline'") && !low.some((s) => s.startsWith("'nonce-") || s.startsWith("'sha"))) {
      findings.push({
        severity: "HIGH",
        code: "CSP_UNSAFE_INLINE_SCRIPT",
        header: "Content-Security-Policy",
        detail: "script-src permits 'unsafe-inline' without cryptographic nonces or SRI hashes.",
        remediation: "Use per-request 'nonce-...' or sha384 SRI pins.",
      });
    }
    if (low.includes("'unsafe-eval'")) {
      findings.push({
        severity: "HIGH",
        code: "CSP_UNSAFE_EVAL",
        header: "Content-Security-Policy",
        detail: "script-src permits 'unsafe-eval'.",
        remediation: "Remove 'unsafe-eval' and pre-compile templates.",
      });
    }
    if (low.includes("*") || low.includes("data:") || low.includes("http:")) {
      findings.push({
        severity: "CRITICAL",
        code: "CSP_WILDCARD_OR_DATA_SCRIPT",
        header: "Content-Security-Policy",
        detail: "script-src allows '*', 'http:', or 'data:' URIs, permitting arbitrary XSS script loads.",
        remediation: "Restrict script-src to 'self' and explicit HTTPS origins.",
      });
    }
    if (!("object-src" in cspMap)) {
      findings.push({
        severity: "WARN",
        code: "CSP_MISSING_OBJECT_SRC",
        header: "Content-Security-Policy",
        detail: "Missing object-src 'none'.",
        remediation: "Add object-src 'none'; base-uri 'self';.",
      });
    }
  }

  const hsts = hdrs["strict-transport-security"] || "";
  if (!hsts) {
    findings.push({
      severity: "HIGH",
      code: "MISSING_HSTS",
      header: "Strict-Transport-Security",
      detail: "Missing HSTS exposes first-visit HTTP connections to SSL stripping.",
      remediation: "Set Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
    });
  } else {
    const mAge = hsts.match(/max-age\s*=\s*(\d+)/i);
    const age = mAge ? Number(mAge[1]) : 0;
    if (age < 31536000) {
      findings.push({
        severity: "WARN",
        code: "WEAK_HSTS_MAX_AGE",
        header: "Strict-Transport-Security",
        detail: `HSTS max-age (${age}s) is below the 1-year (31536000s) preload standard.`,
        remediation: "Increase max-age to 31536000 or 63072000.",
      });
    }
  }

  const xfo = (hdrs["x-frame-options"] || "").toUpperCase();
  if (!("frame-ancestors" in cspMap) && xfo !== "DENY" && xfo !== "SAMEORIGIN") {
    findings.push({
      severity: "WARN",
      code: "MISSING_CLICKJACKING_GUARD",
      header: "X-Frame-Options / frame-ancestors",
      detail: "Neither CSP frame-ancestors nor X-Frame-Options is enforced.",
      remediation: "Add frame-ancestors 'none' and X-Frame-Options: DENY.",
    });
  }

  if ((hdrs["x-content-type-options"] || "").toLowerCase() !== "nosniff") {
    findings.push({
      severity: "WARN",
      code: "MISSING_NOSNIFF",
      header: "X-Content-Type-Options",
      detail: "Missing X-Content-Type-Options: nosniff.",
      remediation: "Add X-Content-Type-Options: nosniff.",
    });
  }

  if (!hdrs["referrer-policy"]) {
    findings.push({
      severity: "INFO",
      code: "MISSING_REFERRER_POLICY",
      header: "Referrer-Policy",
      detail: "Missing Referrer-Policy.",
      remediation: "Set Referrer-Policy: strict-origin-when-cross-origin.",
    });
  }
  if (!hdrs["permissions-policy"]) {
    findings.push({
      severity: "INFO",
      code: "MISSING_PERMISSIONS_POLICY",
      header: "Permissions-Policy",
      detail: "Missing Permissions-Policy.",
      remediation: "Set Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=().",
    });
  }

  const acao = (hdrs["access-control-allow-origin"] || "").trim();
  const acac = (hdrs["access-control-allow-credentials"] || "").trim().toLowerCase();
  if (acao === "null") {
    findings.push({
      severity: "CRITICAL",
      code: "CORS_ALLOW_NULL_ORIGIN",
      header: "Access-Control-Allow-Origin",
      detail: "Access-Control-Allow-Origin: null enables sandboxed iframe credential theft!",
      remediation: "Never allow 'null' origin.",
    });
  } else if (acao === "*" && acac === "true") {
    findings.push({
      severity: "CRITICAL",
      code: "CORS_WILDCARD_WITH_CREDENTIALS",
      header: "Access-Control-Allow-Origin",
      detail: "Wildcard '*' combined with Allow-Credentials: true indicates broken CORS config.",
      remediation: "Use an explicit HTTPS origin allowlist + Vary: Origin.",
    });
  }

  for (const b of ["server", "x-powered-by", "x-aspnet-version"]) {
    const val = hdrs[b] || "";
    if (val && (b !== "server" || /\d+\.\d+/.test(val))) {
      findings.push({
        severity: "INFO",
        code: "SERVER_VERSION_BANNER_LEAK",
        header: b,
        detail: `Header '${b}: ${val}' discloses backend runtime/version.`,
        remediation: "Strip X-Powered-By and disable server_tokens.",
      });
    }
  }

  const penalty = findings.reduce(
    (acc, f) => acc + (f.severity === "CRITICAL" ? 32 : f.severity === "HIGH" ? 16 : f.severity === "WARN" ? 7 : 2),
    0
  );
  const score = Math.max(0, Math.min(100, 100 - penalty));
  const grade = scoreToGrade(score);

  const markdownReport = [
    `# HeaderGuard Security Audit — Grade: ${grade} (${score}/100) · ${targetLabel}`,
    "",
    `- **Headers Inspected**: ${Object.keys(hdrs).length} · **Findings**: ${findings.length}`,
    "",
    "## Pentest Findings & Remediations",
    ...(findings.length
      ? findings.map((f) => `- **[${f.severity}] \`${f.code}\`** (\`${f.header}\`): ${f.detail} *Fix*: ${f.remediation}`)
      : ["- All OWASP & SOC2 HTTP security headers passed with zero warnings!"]),
  ].join("\n");

  return { score, grade, parsedHeaders: hdrs, cspDirectives: cspMap, findings, markdownReport };
}

export function buildHardenedPlatformConfigsBrowser(opts = {}) {
  const scripts = ["'self'", ...(opts.allowedScriptOrigins || [])].join(" ").trim();
  const connects = ["'self'", ...(opts.allowedConnectOrigins || [])].join(" ").trim();
  const frameAnc = opts.allowFraming ? "'self'" : "'none'";
  const xfo = opts.allowFraming ? "SAMEORIGIN" : "DENY";

  const csp = `default-src 'self'; script-src ${scripts}; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; connect-src ${connects}; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors ${frameAnc}; upgrade-insecure-requests`;

  const kv = [
    ["Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"],
    ["Content-Security-Policy", csp],
    ["X-Content-Type-Options", "nosniff"],
    ["X-Frame-Options", xfo],
    ["Referrer-Policy", "strict-origin-when-cross-origin"],
    ["Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()"],
    ["Cross-Origin-Opener-Policy", "same-origin"],
  ];

  return {
    csp,
    nginx: [
      "# Nginx Hardened A+ Security Headers (include inside location {} blocks that define add_header)",
      "server_tokens off;",
      ...kv.map(([k, v]) => `add_header ${k} "${v}" always;`),
      "",
    ].join("\n"),
    cloudflare_headers: ["# Cloudflare Pages _headers", "/*", ...kv.map(([k, v]) => `  ${k}: ${v}`), ""].join("\n"),
    vercel_json: JSON.stringify(
      { headers: [{ source: "/(.*)", headers: kv.map(([key, value]) => ({ key, value })) }] },
      null,
      2
    ),
    nextjs_config: [
      "// next.config.mjs — Hardened A+ Security Headers",
      "export default {",
      "  poweredByHeader: false,",
      "  async headers() {",
      '    return [{ source: "/:path*", headers: ' + JSON.stringify(kv.map(([key, value]) => ({ key, value })), null, 2) + " }];",
      "  },",
      "};",
    ].join("\n"),
    caddyfile: ["# Caddyfile — Hardened A+ Security Headers", "header {", "  -Server", "  -X-Powered-By", ...kv.map(([k, v]) => `  ${k} "${v}"`), "}"].join("\n"),
  };
}
