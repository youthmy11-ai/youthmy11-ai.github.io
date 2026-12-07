import { validateLicenseKeyFormat } from "./checkout.js";

export function isOpaGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-OP-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const DEFAULT_ALLOW_TRUE_RE = /\bdefault\s+(?:allow|authorized|permit)\s*:?=\s*true\b/i;
const PUBLIC_OPA_8181_RE = /(?:--addr[=\s]+(?:0\.0\.0\.0)?\:8181|0\.0\.0\.0:8181)/i;
const HTTP_SEND_SSRF_OR_SKIP_TLS_RE = /http\.send\s*\(\s*\{[^\}]*(?:input\.|tls_insecure_skip_verify\s*:\s*true)/i;
const ALLOWED_JWKS_GUARD_RE = /allowed_jwks\[input\./i;
const GATEKEEPER_DRYRUN_OR_WARN_RE = /enforcementAction\s*:\s*['"]?(?:dryrun|warn)\b/i;

export function buildHardenedOpaBlueprintBrowser() {
  return `# opa run --server --addr 127.0.0.1:8181 --authentication=token --authorization=basic
# Gatekeeper Constraint: enforcementAction: deny
package authz
import rego.v1

default allow := false
allowed_jwks := {"https://idp.internal.example/.well-known/jwks.json"}

allow if {
    allowed_jwks[input.jwks_uri]
    resp := http.send({"method": "GET", "url": input.jwks_uri, "force_cache": true, "force_cache_duration_seconds": 300, "timeout": "2s"})
    resp.status_code == 200
}`;
}

export function auditOpaCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (DEFAULT_ALLOW_TRUE_RE.test(raw)) {
    findings.push({
      ruleId: "OP_REGO_DEFAULT_ALLOW_TRUE_FAIL_OPEN",
      severity: "critical",
      title: "OPA Rego policy declares `default allow := true`, failing open whenever rule bodies evaluate to undefined!",
      remediation: "Always declare fail-closed `default allow := false` and explicitly enumerate allow conditions.",
    });
  }

  if (PUBLIC_OPA_8181_RE.test(raw)) {
    findings.push({
      ruleId: "OP_PUBLIC_8181_SERVER_MISSING_AUTHN",
      severity: "critical",
      title: "OPA `--server` binds `0.0.0.0:8181` / `:8181`, exposing `/v1/policies` & `/v1/data` policy tampering without auth!",
      remediation: "Bind `127.0.0.1:8181` or Unix domain socket and enable `--authentication=token --authorization=basic`.",
    });
  }

  if (HTTP_SEND_SSRF_OR_SKIP_TLS_RE.test(raw) && !ALLOWED_JWKS_GUARD_RE.test(raw)) {
    findings.push({
      ruleId: "OP_HTTP_SEND_UNTRUSTED_INPUT_URL_OR_INSECURE_TLS",
      severity: "high",
      title: "Rego `http.send()` fetches caller-controlled `input.*` URL or sets `tls_insecure_skip_verify: true` (SSRF / MITM)!",
      remediation: "Gate `http.send()` URLs against a static allowlist set, enforce TLS verification, and set `timeout` + `force_cache`.",
    });
  }

  if (GATEKEEPER_DRYRUN_OR_WARN_RE.test(raw)) {
    findings.push({
      ruleId: "OP_GATEKEEPER_ENFORCEMENT_DRYRUN_OR_WARN_BYPASS",
      severity: "medium",
      title: "OPA Gatekeeper Constraint leaves `enforcementAction: dryrun / warn`, allowing non-compliant pods into production!",
      remediation: "Promote production Gatekeeper constraints to `enforcementAction: deny`.",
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
    safeBlueprint: buildHardenedOpaBlueprintBrowser(),
  };
}
