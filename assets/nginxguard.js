import { validateLicenseKeyFormat } from "./checkout.js";

export function isNginxGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-NG-") || upper.startsWith("FS-PRO-BUNDLE-");
}

export function buildHardenedNginxConfBrowser(domain = "api.example.com", upstream = "http://127.0.0.1:8080") {
  return `# NginxGuard Hardened Reverse-Proxy Baseline (${domain})
server_tokens off;
limit_req_zone $binary_remote_addr zone=api_limit:10m rate=20r/s;

server {
    listen 443 ssl http2;
    server_name ${domain};
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 10m;

    location /static/ {
        alias /var/www/static/;
    }

    location / {
        limit_req zone=api_limit burst=40 nodelay;
        proxy_pass ${upstream};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_hide_header X-Powered-By;
    }
}`;
}

export function auditNginxConfBrowser(rawConf) {
  const cleaned = String(rawConf || "").replace(/#[^\r\n]*/g, "");
  const findings = [];

  for (const m of cleaned.matchAll(/location\s+([^\s{]+)\s*\{([^}]*)\}/gis)) {
    const locPath = m[1].trim();
    const body = m[2];
    const aliasMatch = body.match(/\balias\s+([^;\s]+)\s*;/i);
    if (aliasMatch && !locPath.startsWith("~") && !locPath.endsWith("/")) {
      findings.push({
        ruleId: "NGINX_OFF_BY_SLASH_ALIAS_TRAVERSAL",
        severity: "critical",
        title: `Off-by-slash path traversal in 'location ${locPath}' using 'alias' (attackers request '${locPath}../.env' to read parent directory!)`,
        remediation: `Add a trailing slash to both location and alias: 'location ${locPath}/ { alias ${aliasMatch[1].replace(/\/$/, "")}/; }'.`,
      });
    }
  }

  if (/\bproxy_pass\s+https?:\/\/\$(?:http_|arg_)/i.test(cleaned)) {
    findings.push({
      ruleId: "NGINX_OPEN_PROXY_SSRF",
      severity: "critical",
      title: "proxy_pass interpolates untrusted $http_* or $arg_* request input (direct SSRF to 169.254.169.254 cloud metadata)",
      remediation: "Route only to static internal upstream blocks and never interpolate client headers/query args into proxy_pass.",
    });
  }

  if (/proxy_pass/i.test(cleaned) && !/proxy_set_header\s+Host\s+\$host\b/i.test(cleaned)) {
    findings.push({
      ruleId: "NGINX_MISSING_SAFE_HOST_HEADER",
      severity: "high",
      title: "proxy_pass block omits 'proxy_set_header Host $host;' (enables Host-header password-reset & cache poisoning)",
      remediation: "Set 'proxy_set_header Host $host;' explicitly instead of forwarding raw $http_host or upstream defaults.",
    });
  }

  if (!/\bserver_tokens\s+off\s*;/i.test(cleaned)) {
    findings.push({
      ruleId: "NGINX_SERVER_TOKENS_EXPOSED",
      severity: "medium",
      title: "Missing 'server_tokens off;' exposes exact Nginx version in Server headers & 404/502 error pages",
      remediation: "Add 'server_tokens off;' in the http or server context.",
    });
  }

  if (!/\blimit_req(?:_zone)?\b/i.test(cleaned)) {
    findings.push({
      ruleId: "NGINX_MISSING_RATE_LIMIT",
      severity: "high",
      title: "No limit_req_zone / limit_req configured (vulnerable to L7 credential stuffing & origin exhaustion)",
      remediation: "Configure 'limit_req_zone $binary_remote_addr zone=api_limit:10m rate=20r/s;' and apply 'limit_req'.",
    });
  }

  if (/ssl_protocols\s+[^;]*(?:SSLv2|SSLv3|TLSv1(?:\.0|\.1)?(?![.0-9]))/i.test(cleaned)) {
    findings.push({
      ruleId: "NGINX_LEGACY_TLS_PROTOCOL",
      severity: "high",
      title: "Deprecated TLSv1.0 / TLSv1.1 / SSLv3 enabled in ssl_protocols",
      remediation: "Restrict ssl_protocols strictly to 'TLSv1.2 TLSv1.3;'.",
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
    hardenedConf: buildHardenedNginxConfBrowser(),
  };
}
