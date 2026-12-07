import { validateLicenseKeyFormat } from "./checkout.js";

export function isEnvoyGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-EX-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const PUBLIC_ENVOY_ADMIN_9901_RE = /admin\s*:[\s\S]{0,180}?address\s*:\s*0\.0\.0\.0[\s\S]{0,80}?9901/i;
const EXT_AUTHZ_FAIL_OPEN_RE = /failure_mode_allow\s*:\s*true/i;
const UNTRUSTED_XFF_SPOOF_RE = /use_remote_address\s*:\s*false/i;
const PERMISSIVE_OR_DISABLE_MTLS_RE = /mtls\s*:[\s\S]{0,60}?mode\s*:\s*(?:PERMISSIVE|DISABLE)/i;

export function buildHardenedEnvoyBlueprintBrowser() {
  return `admin:
  address:
    socket_address: { address: 127.0.0.1, port_value: 9901 }
# http_connection_manager: use_remote_address: true, xff_num_trusted_hops: 1
# envoy.filters.http.ext_authz: failure_mode_allow: false
---
apiVersion: security.istio.io/v1
kind: PeerAuthentication
spec:
  mtls:
    mode: STRICT`;
}

export function auditEnvoyCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (PUBLIC_ENVOY_ADMIN_9901_RE.test(raw)) {
    findings.push({
      ruleId: "EX_ENVOY_ADMIN_9901_BOUND_TO_0_0_0_0",
      severity: "critical",
      title: "Envoy `admin:` interface binds `0.0.0.0:9901`, exposing `/config_dump` TLS secrets and `/quitquitquit` shutdowns!",
      remediation: "Bind Envoy `admin.address` strictly to `127.0.0.1` or a Unix domain socket.",
    });
  }

  if (EXT_AUTHZ_FAIL_OPEN_RE.test(raw)) {
    findings.push({
      ruleId: "EX_EXT_AUTHZ_FAILURE_MODE_ALLOW_AUTH_BYPASS",
      severity: "critical",
      title: "`envoy.filters.http.ext_authz` sets `failure_mode_allow: true`, bypassing auth whenever the policy service times out!",
      remediation: "Set `failure_mode_allow: false` (fail-closed) on all authentication & RBAC filters.",
    });
  }

  if (UNTRUSTED_XFF_SPOOF_RE.test(raw)) {
    findings.push({
      ruleId: "EX_USE_REMOTE_ADDRESS_FALSE_XFF_IP_SPOOFING",
      severity: "high",
      title: "`http_connection_manager` sets `use_remote_address: false`, trusting client-forged `X-Forwarded-For` headers!",
      remediation: "Set `use_remote_address: true` and configure exact `xff_num_trusted_hops`.",
    });
  }

  if (PERMISSIVE_OR_DISABLE_MTLS_RE.test(raw)) {
    findings.push({
      ruleId: "EX_ISTIO_PEER_AUTHENTICATION_PERMISSIVE_OR_DISABLED",
      severity: "medium",
      title: "Istio `PeerAuthentication` leaves `mtls.mode: PERMISSIVE / DISABLE`, permitting plaintext pod-to-pod spoofing!",
      remediation: "Enforce `mtls.mode: STRICT` across production namespaces in Istio `PeerAuthentication`.",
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
    safeBlueprint: buildHardenedEnvoyBlueprintBrowser(),
  };
}
