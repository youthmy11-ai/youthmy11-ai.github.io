import { validateLicenseKeyFormat } from "./checkout.js";

export function isGrafanaGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-GR-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const ANONYMOUS_ADMIN_OR_EDITOR_RE = /(?:\[auth\.anonymous\][\s\S]{0,160}?enabled\s*=\s*true[\s\S]{0,120}?org_role\s*=\s*(?:Admin|Editor)|GF_AUTH_ANONYMOUS_ORG_ROLE\s*[=:]\s*['"]?(?:Admin|Editor))/i;
const PROMETHEUS_PUBLIC_ADMIN_API_RE = /(?:--web\.enable-admin-api|--web\.enable-lifecycle[\s\S]{0,120}?0\.0\.0\.0:9090|0\.0\.0\.0:9090[\s\S]{0,120}?--web\.enable-(?:admin-api|lifecycle))/i;
const UNSIGNED_BACKEND_PLUGINS_RE = /(?:allow_loading_unsigned_plugins\s*=\s*[A-Za-z0-9_,-]+|GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS\s*[=:]\s*['"]?[A-Za-z0-9_,-]+)/i;
const DISABLE_SANITIZE_HTML_OR_CLEARTEXT_JSONDATA_RE = /(?:disable_sanitize_html\s*=\s*true|GF_PANELS_DISABLE_SANITIZE_HTML\s*[=:]\s*['"]?true|\bjsonData\s*:\s*\r?\n(?:\s+.*\r?\n){0,5}?\s+(?:password|apiKey|secret)\s*:)/i;

export function buildHardenedGrafanaBlueprintBrowser() {
  return `[auth.anonymous]
enabled = false
org_role = Viewer

[plugins]
allow_loading_unsigned_plugins =

[panels]
disable_sanitize_html = false

# prometheus --web.listen-address=127.0.0.1:9090 --web.config.file=/etc/prometheus/web-tls.yml`;
}

export function auditGrafanaCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (ANONYMOUS_ADMIN_OR_EDITOR_RE.test(raw)) {
    findings.push({
      ruleId: "GR_ANONYMOUS_ADMIN_OR_EDITOR_AUTH_BYPASS",
      severity: "critical",
      title: "Grafana `[auth.anonymous]` enables `org_role = Admin / Editor`, granting unauthenticated SQL/PromQL datasource execution!",
      remediation: "Set `[auth.anonymous] enabled = false` and enforce OIDC / SAML SSO with `org_role = Viewer` least privilege.",
    });
  }

  if (PROMETHEUS_PUBLIC_ADMIN_API_RE.test(raw)) {
    findings.push({
      ruleId: "GR_PROMETHEUS_ADMIN_API_0_0_0_0_TSDB_WIPE",
      severity: "critical",
      title: "Prometheus enables `--web.enable-admin-api` / `0.0.0.0:9090`, exposing unauthenticated `/api/v1/admin/tsdb/delete_series` wipes!",
      remediation: "Remove `--web.enable-admin-api`, bind `127.0.0.1:9090`, and enforce mTLS / Basic Auth in `--web.config.file`.",
    });
  }

  if (UNSIGNED_BACKEND_PLUGINS_RE.test(raw)) {
    findings.push({
      ruleId: "GR_ALLOW_LOADING_UNSIGNED_PLUGINS_BACKEND_RCE",
      severity: "high",
      title: "Grafana sets `allow_loading_unsigned_plugins`, executing unverified Go backend plugin binaries inside the server process!",
      remediation: "Clear `allow_loading_unsigned_plugins` and sign internal plugins with a private Grafana manifest key.",
    });
  }

  if (DISABLE_SANITIZE_HTML_OR_CLEARTEXT_JSONDATA_RE.test(raw)) {
    findings.push({
      ruleId: "GR_DISABLE_SANITIZE_HTML_XSS_OR_JSONDATA_SECRET",
      severity: "medium",
      title: "Grafana sets `disable_sanitize_html = true` (stored panel XSS) or stores datasource secrets in plaintext `jsonData:`!",
      remediation: "Keep `disable_sanitize_html = false` and move credentials into encrypted `secureJsonData:` with `${ENV_VAR}`.",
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
    safeBlueprint: buildHardenedGrafanaBlueprintBrowser(),
  };
}
