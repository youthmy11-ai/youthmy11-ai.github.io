import { validateLicenseKeyFormat } from "./checkout.js";

export function isCaddyGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-CD-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const PUBLIC_ADMIN_API_RE = /(?:admin\s+0\.0\.0\.0:2019|api\.insecure\s*=\s*true|insecure\s*:\s*true)/i;
const UPSTREAM_TLS_SKIP_RE = /(?:tls_insecure_skip_verify|insecureSkipVerify\s*:\s*true)/i;
const TRUSTED_PROXIES_ANY_RE = /(?:trusted_proxies\s+(?:static\s+)?0\.0\.0\.0\/0|trustedIPs\s*:\s*\[\s*["']0\.0\.0\.0\/0["'])/i;
const DIRECTORY_BROWSE_ENABLED_RE = /file_server\s+browse\b/i;

export function buildHardenedCaddyBlueprintBrowser() {
  return `# Hardened Caddy v2 Config: Unix Admin Socket + Pinned Trusted Proxies + Verified mTLS + Dotfile Block
{
  admin unix//run/caddy/admin.sock
  servers {
    trusted_proxies static 10.10.0.0/16
  }
}

app.acme.io {
  @dotfiles path */.*
  respond @dotfiles 403
  reverse_proxy https://backend.internal:8443 {
    header_up -X-Forwarded-User
    transport http {
      tls_trusted_ca_certs /etc/caddy/internal-ca.pem
    }
  }
}`;
}

export function auditCaddyCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .join("\n");

  const findings = [];

  if (PUBLIC_ADMIN_API_RE.test(active)) {
    findings.push({
      ruleId: "CD_PUBLIC_CADDY_ADMIN_2019_OR_TRAEFIK_INSECURE_API",
      severity: "critical",
      title: "Caddy `admin 0.0.0.0:2019` or Traefik `api.insecure=true` enables instant unauthenticated proxy takeover!",
      remediation: "Bind Caddy admin to `unix//run/caddy/admin.sock` (or `admin off`) and gate Traefik API behind mTLS/auth.",
    });
  }

  if (TRUSTED_PROXIES_ANY_RE.test(active)) {
    findings.push({
      ruleId: "CD_TRUSTED_PROXIES_WILDCARD_IDENTITY_SPOOF",
      severity: "critical",
      title: "`trusted_proxies 0.0.0.0/0` lets attackers spoof `X-Forwarded-For` & `forward_auth` SSO headers!",
      remediation: "Pin `trusted_proxies` strictly to internal load-balancer CIDRs and strip inbound `X-Forwarded-User` headers.",
    });
  }

  if (UPSTREAM_TLS_SKIP_RE.test(active)) {
    findings.push({
      ruleId: "CD_UPSTREAM_TLS_INSECURE_SKIP_VERIFY_MITM",
      severity: "high",
      title: "Reverse proxy sets `tls_insecure_skip_verify` / `insecureSkipVerify: true`, exposing upstream traffic to MITM!",
      remediation: "Verify upstream TLS certificates against an internal CA bundle via `tls_trusted_ca_certs` / `rootCAs`.",
    });
  }

  if (DIRECTORY_BROWSE_ENABLED_RE.test(active)) {
    findings.push({
      ruleId: "CD_FILE_SERVER_DIRECTORY_BROWSE_LEAK",
      severity: "medium",
      title: "Caddy `file_server browse` exposes full static directory listings, backup archives & dotfiles!",
      remediation: "Remove `browse` from production `file_server` blocks and return `403` on `*/.*` dotfile paths.",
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
    hardenedCaddy: buildHardenedCaddyBlueprintBrowser(),
  };
}
