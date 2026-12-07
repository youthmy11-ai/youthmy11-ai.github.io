import { validateLicenseKeyFormat } from "./checkout.js";

export function isKongGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-AP-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const PUBLIC_ADMIN_OR_DEFAULT_KEY_RE = /(?:admin_listen\s*=\s*0\.0\.0\.0:800[12]|edd1c9f034335f136f87ad84b625c8f1)/i;
const SERVERLESS_LUA_OS_EXEC_RE = /(?:pre-function|post-function|serverless)[\s\S]{0,280}?(?:os\.execute|io\.popen|loadstring)/i;
const GATEWAY_SERVICES_RE = /^\s*services\s*:/im;
const GATEWAY_AUTH_RATE_RE = /(?:\bopenid-connect\b|\bjwt\b|\bkey-auth\b|\boauth2\b)[\s\S]{0,400}?\brate-limiting\b|\brate-limiting\b[\s\S]{0,400}?(?:\bopenid-connect\b|\bjwt\b|\bkey-auth\b|\boauth2\b)/i;
const UPSTREAM_TLS_FALSE_RE = /(?:tls_verify|ssl_verify)\s*:\s*false/i;

export function buildHardenedKongBlueprintBrowser() {
  return `# admin_listen = 127.0.0.1:8444 ssl
# enforce_rbac = on
_format_version: "3.0"
services:
  - name: payments-upstream
    url: https://payments-internal.acme.svc:8443
    tls_verify: true
    routes:
      - name: public-payments
        paths: ["/v1/payments"]
plugins:
  - name: openid-connect
    service: payments-upstream
  - name: rate-limiting
    service: payments-upstream
    config:
      minute: 120
      policy: redis`;
}

export function auditKongCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (PUBLIC_ADMIN_OR_DEFAULT_KEY_RE.test(raw)) {
    findings.push({
      ruleId: "AP_PUBLIC_KONG_8001_ADMIN_OR_APISIX_DEFAULT_ADMIN_KEY",
      severity: "critical",
      title: "API Gateway binds `admin_listen = 0.0.0.0:8001` or uses APISIX hardcoded `edd1c9f034...` default admin key!",
      remediation: "Bind Admin API strictly to `127.0.0.1:8444 ssl` (`enforce_rbac = on`) and rotate APISIX admin tokens.",
    });
  }

  if (SERVERLESS_LUA_OS_EXEC_RE.test(raw)) {
    findings.push({
      ruleId: "AP_SERVERLESS_LUA_PRE_FUNCTION_OS_EXECUTE_RCE",
      severity: "critical",
      title: "Kong `pre-function` / `post-function` Lua hook invokes `os.execute` / `io.popen` / `loadstring` RCE!",
      remediation: "Disable untrusted serverless Lua plugins (`bundled` allowlist) and ban OS shell calls in OpenResty.",
    });
  }

  if (GATEWAY_SERVICES_RE.test(raw) && !GATEWAY_AUTH_RATE_RE.test(raw)) {
    findings.push({
      ruleId: "AP_GATEWAY_SERVICE_MISSING_AUTH_AND_RATE_LIMIT_PLUGINS",
      severity: "high",
      title: "Declarative API Gateway `services:` routes traffic without paired OIDC/JWT auth and `rate-limiting` plugins!",
      remediation: "Attach `openid-connect` / `jwt` authentication plus Redis-backed `rate-limiting` on gateway services.",
    });
  }

  if (UPSTREAM_TLS_FALSE_RE.test(raw)) {
    findings.push({
      ruleId: "AP_UPSTREAM_TLS_VERIFICATION_DISABLED",
      severity: "medium",
      title: "Upstream service sets `tls_verify: false` / `ssl_verify: false`, exposing east-west microservice traffic to MITM!",
      remediation: "Set `tls_verify: true` and pin internal PKI root CAs on all east-west gateway upstreams.",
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
    safeBlueprint: buildHardenedKongBlueprintBrowser(),
  };
}
