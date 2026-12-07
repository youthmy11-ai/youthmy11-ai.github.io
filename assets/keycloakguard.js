import { validateLicenseKeyFormat } from "./checkout.js";

export function isKeycloakGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-KC-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const WILDCARD_REDIRECT_OR_IMPLICIT_RE = /(?:"redirectUris"\s*:\s*\[[^\]]*"\*"|"webOrigins"\s*:\s*\[[^\]]*"\*"|"implicitFlowEnabled"\s*:\s*true)/i;
const DIRECT_GRANT_OR_NO_PKCE_RE = /(?:"directAccessGrantsEnabled"\s*:\s*true|"publicClient"\s*:\s*true(?![\s\S]{0,400}?"pkce\.code\.challenge\.method"\s*:\s*"S256"))/i;
const BRUTE_FORCE_OFF_OR_SSL_NONE_RE = /(?:"bruteForceProtected"\s*:\s*false|"sslRequired"\s*:\s*"none")/i;
const FULL_SCOPE_TRUE_RE = /"fullScopeAllowed"\s*:\s*true/i;

export function buildHardenedKeycloakBlueprintBrowser() {
  return `{
  "realm": "acme-prod",
  "sslRequired": "all",
  "bruteForceProtected": true,
  "failureFactor": 5,
  "clients": [
    {
      "clientId": "spa-portal",
      "publicClient": true,
      "standardFlowEnabled": true,
      "implicitFlowEnabled": false,
      "directAccessGrantsEnabled": false,
      "fullScopeAllowed": false,
      "redirectUris": ["https://app.acme.io/auth/callback"],
      "webOrigins": ["https://app.acme.io"],
      "attributes": { "pkce.code.challenge.method": "S256" }
    }
  ]
}`;
}

export function auditKeycloakCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (WILDCARD_REDIRECT_OR_IMPLICIT_RE.test(raw)) {
    findings.push({
      ruleId: "KC_WILDCARD_REDIRECT_URI_OR_IMPLICIT_FLOW_ENABLED",
      severity: "critical",
      title: "Keycloak client allows wildcard `redirectUris`/`webOrigins` `['*']` or legacy OAuth2 Implicit Flow!",
      remediation: "Pin exact HTTPS callback URIs, set `webOrigins` to exact origins, and set `implicitFlowEnabled: false`.",
    });
  }

  if (DIRECT_GRANT_OR_NO_PKCE_RE.test(raw)) {
    findings.push({
      ruleId: "KC_DIRECT_ACCESS_ROPC_OR_PUBLIC_CLIENT_MISSING_PKCE_S256",
      severity: "critical",
      title: "Client enables ROPC `directAccessGrantsEnabled: true` (MFA bypass) or `publicClient` omits PKCE `S256`!",
      remediation: "Set `directAccessGrantsEnabled: false` and enforce `pkce.code.challenge.method: 'S256'`.",
    });
  }

  if (BRUTE_FORCE_OFF_OR_SSL_NONE_RE.test(raw)) {
    findings.push({
      ruleId: "KC_BRUTE_FORCE_PROTECTION_DISABLED_OR_SSL_NONE",
      severity: "high",
      title: "Keycloak realm disables `bruteForceProtected` or sets `sslRequired: 'none'`!",
      remediation: "Enable `bruteForceProtected: true` (`failureFactor <= 5`) and set `sslRequired: 'all'`.",
    });
  }

  if (FULL_SCOPE_TRUE_RE.test(raw)) {
    findings.push({
      ruleId: "KC_FULL_SCOPE_ALLOWED_OVERPRIVILEGED_ACCESS_TOKEN",
      severity: "medium",
      title: "Client sets `fullScopeAllowed: true`, injecting all user realm/admin roles into every minted JWT!",
      remediation: "Set `fullScopeAllowed: false` and attach explicit least-privilege audience/client scopes.",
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
    safeBlueprint: buildHardenedKeycloakBlueprintBrowser(),
  };
}
