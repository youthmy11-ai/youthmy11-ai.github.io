import { validateLicenseKeyFormat } from "./checkout.js";

const NGINX_LINE_RE =
  /^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)(?:\s+HTTP\/[0-9.]+)?"\s+(\d{3})\s+(\d+|-)(?:\s+"([^"]*)"\s+"([^"]*)")?(?:\s+(\d+\.\d+))?/;

const ATTACK_PATTERNS = [
  ["DOTFILE_OR_SECRET_PROBE", /\/\.env|\/\.git\/|\/wp-config\.php|\/phpinfo\.php|\/actuator\/env|\/server-status/i],
  ["PATH_TRAVERSAL_LFI", /\.\.\/|\.\.\\|\/etc\/passwd|\/proc\/self\/environ/i],
  ["SQL_INJECTION_PROBE", /union\s+select|or\s+1=1|sleep\(\d+\)|benchmark\(|information_schema/i],
  ["XSS_OR_JNDI_EXPLOIT", /<script\b|javascript:|\$\{jndi:|onerror\s*=/i],
];

export function isLogPulsePro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-LP-") || upper.startsWith("FS-PRO-BUNDLE-");
}

function percentile(sorted, pct) {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((pct / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(2));
}

function parseSingleLine(line) {
  const s = String(line || "").trim();
  if (!s) return null;
  if (s.startsWith("{")) {
    try {
      const obj = JSON.parse(s);
      const ip = String(obj.ip || obj.remote_addr || obj.client_ip || "0.0.0.0");
      const path = String(obj.path || obj.uri || obj.url || "/");
      const status = Number(obj.status || obj.status_code || 200);
      const rtMs =
        obj.latency_ms != null ? Number(obj.latency_ms) : obj.request_time != null ? Number(obj.request_time) * 1000 : null;
      return { ip, path, status, rtMs };
    } catch {
      return null;
    }
  }
  const m = s.match(NGINX_LINE_RE);
  if (!m) return null;
  return {
    ip: m[1],
    path: m[4],
    status: Number(m[5]),
    rtMs: m[9] != null ? Number(m[9]) * 1000 : null,
  };
}

export function buildFirewallMitigationBrowser(suspiciousIps) {
  const ips = suspiciousIps.map(([ip]) => ip).filter((ip) => ip && !ip.includes("/"));
  if (!ips.length) {
    return {
      nginxDeny: "# No malicious IPs flagged.\n",
      cloudflareWaf: "# No malicious IPs flagged.\n",
      ufwCommands: "# No malicious IPs flagged.\n",
    };
  }
  return {
    nginxDeny: ["# /etc/nginx/conf.d/logpulse-blocklist.conf", ...ips.map((ip) => `deny ${ip};`), ""].join("\n"),
    cloudflareWaf: `(ip.src in {${ips.join(" ")}})\n`,
    ufwCommands: ["#!/usr/bin/env bash", ...ips.map((ip) => `ufw insert 1 deny from ${ip} to any`), ""].join("\n"),
  };
}

export function analyzeAccessLogsBrowser(rawLogsText) {
  const statusBuckets = { "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0 };
  const latencies = [];
  const authFails = new Map();
  const attackScore = new Map();
  const threatHits = [];
  let totalRequests = 0;

  for (const rawLine of String(rawLogsText || "").split(/\r?\n/)) {
    const parsed = parseSingleLine(rawLine);
    if (!parsed) continue;
    totalRequests += 1;
    const { ip, path, status, rtMs } = parsed;

    if (status >= 200 && status < 300) statusBuckets["2xx"] += 1;
    else if (status >= 300 && status < 400) statusBuckets["3xx"] += 1;
    else if (status >= 400 && status < 500) {
      statusBuckets["4xx"] += 1;
      if (status === 401 || status === 403 || status === 429) {
        authFails.set(ip, (authFails.get(ip) || 0) + 1);
      }
    } else if (status >= 500) statusBuckets["5xx"] += 1;

    if (rtMs != null && Number.isFinite(rtMs)) latencies.push(rtMs);

    let decoded = path;
    try {
      decoded = decodeURIComponent(path);
    } catch {
      decoded = path;
    }
    for (const [cat, re] of ATTACK_PATTERNS) {
      if (re.test(decoded)) {
        attackScore.set(ip, (attackScore.get(ip) || 0) + 1);
        if (threatHits.length < 50) threatHits.push({ ip, category: cat, path: path.slice(0, 120), status });
        break;
      }
    }
  }

  for (const [ip, count] of authFails.entries()) {
    if (count >= 5) {
      attackScore.set(ip, (attackScore.get(ip) || 0) + count);
      if (threatHits.length < 50) {
        threatHits.push({ ip, category: "BRUTE_FORCE_AUTH_BURST", path: `${count}x 401/403/429 responses`, status: 401 });
      }
    }
  }

  latencies.sort((a, b) => a - b);
  const p50Ms = percentile(latencies, 50);
  const p95Ms = percentile(latencies, 95);
  const p99Ms = percentile(latencies, 99);
  const errorRatePct = totalRequests > 0 ? Number(((statusBuckets["5xx"] / totalRequests) * 100).toFixed(2)) : 0;
  const suspiciousIps = [...attackScore.entries()].sort((a, b) => b[1] - a[1]).slice(0, 20);
  const wafPack = buildFirewallMitigationBrowser(suspiciousIps);

  const markdownReport = [
    `# LogPulse Incident Forensics — ${totalRequests} Requests · 5xx Rate: ${errorRatePct}%`,
    "",
    `- **Status Distribution**: 2xx=${statusBuckets["2xx"]} · 3xx=${statusBuckets["3xx"]} · 4xx=${statusBuckets["4xx"]} · **5xx=${statusBuckets["5xx"]}**`,
    `- **Response Latency**: p50=${p50Ms} ms · **p95=${p95Ms} ms** · **p99=${p99Ms} ms**`,
    "",
    "## OWASP Exploit Probes & Brute-Force Actors",
    ...(threatHits.length
      ? threatHits.map((t) => `- **[ALERT] \`${t.ip}\`** (\`${t.category}\` · HTTP ${t.status}): \`${t.path}\``)
      : ["- Zero OWASP exploit probes or brute-force bursts detected."]),
  ].join("\n");

  return {
    totalRequests,
    statusBuckets,
    p50Ms,
    p95Ms,
    p99Ms,
    errorRatePct,
    suspiciousIps,
    threatHits,
    wafPack,
    markdownReport,
  };
}
