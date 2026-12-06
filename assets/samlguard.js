import { validateLicenseKeyFormat } from "./checkout.js";

export function isSamlGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-SM-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const UNSIGNED_ASSERTION_RE = /(?:wantAssertionsSigned|wantAuthnResponseSigned|want_assertions_signed)\s*[:=]\s*(?:false|False|0)\b/i;
const XXE_DOCTYPE_RE = /(?:<!DOCTYPE\b|<!ENTITY\b|resolve_entities\s*=\s*True|noent\s*:\s*true)/i;
const COMMENT_NAMEID_RE = /<(?:saml2?:)?NameID[^>]*>[^<]*<!--/i;
const MISSING_AUDIENCE_OR_REPLAY_RE = /(?:audience\s*[:=]\s*(?:false|null|''|"")|validateInResponseTo\s*[:=]\s*['"]never['"])/i;
const SHA1_SAML_RE = /(?:signatureAlgorithm\s*[:=]\s*['"](?:sha1|rsa-sha1)['"]|xmldsig#(?:rsa-)?sha1)/i;

export function buildHardenedSamlBlueprintBrowser() {
  return `// Hardened B2B Enterprise SAML 2.0 Service Provider Config (Zero XSW / Zero XXE)
import { SAML } from "@node-saml/node-saml";

export function createHardenedSamlSp(idpCertPem, redisCacheProvider) {
  return new SAML({
    callbackUrl: "https://app.acme.io/sso/saml/acs",
    issuer: "https://app.acme.io/saml/metadata",
    audience: "https://app.acme.io/saml/metadata",
    idpCert: idpCertPem,
    wantAssertionsSigned: true,
    wantAuthnResponseSigned: true,
    signatureAlgorithm: "sha256",
    digestAlgorithm: "sha256",
    validateInResponseTo: "always",
    requestIdExpirationPeriodMs: 300000,
    cacheProvider: redisCacheProvider,
    acceptedClockSkewMs: 5000,
  });
}`;
}

export function auditSamlConfigBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => {
      const s = ln.trim();
      return !s.startsWith("//") && !s.startsWith("#");
    })
    .map((ln) => ln.replace(/(?<!:)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (UNSIGNED_ASSERTION_RE.test(active)) {
    findings.push({
      ruleId: "SM_UNSIGNED_ASSERTION_XSW_BYPASS",
      severity: "critical",
      title: "`wantAssertionsSigned: false` or `wantAuthnResponseSigned: false` allows XML Signature Wrapping (`XSW1–XSW8`) arbitrary `NameID` account takeover!",
      remediation: "Enforce both `wantAssertionsSigned: true` and `wantAuthnResponseSigned: true` pinned to per-tenant `idpCert`.",
    });
  }

  if (XXE_DOCTYPE_RE.test(raw)) {
    findings.push({
      ruleId: "SM_XML_DOCTYPE_XXE_ENTITY_EXPANSION",
      severity: "critical",
      title: "`<!DOCTYPE` / `<!ENTITY` or enabled entity resolution on SAML ACS endpoint exposes `/etc/passwd` XXE & Billion-Laughs DoS!",
      remediation: "Reject any SAML XML payload containing `<!DOCTYPE` or `<!ENTITY` before parsing (`defusedxml` / `noent: false`).",
    });
  }

  if (COMMENT_NAMEID_RE.test(raw)) {
    findings.push({
      ruleId: "SM_NAMEID_XML_COMMENT_TRUNCATION_SPOOF",
      severity: "high",
      title: "XML comment inside `<NameID>` (`ceo@acme.io<!-- -->.evil.com`) triggers `CVE-2017-11427` comment-truncation email spoofing!",
      remediation: "Extract full canonical `textContent` across all child text nodes and strip/reject embedded XML comments.",
    });
  }

  if (MISSING_AUDIENCE_OR_REPLAY_RE.test(active)) {
    findings.push({
      ruleId: "SM_DISABLED_AUDIENCE_OR_INRESPONSETO_REPLAY",
      severity: "high",
      title: "`audience: false` or `validateInResponseTo: 'never'` allows cross-SP assertion forwarding & captured SAML response replay!",
      remediation: "Pin `audience` to your exact SP EntityID and enforce `validateInResponseTo: 'always'` backed by a 5-minute Redis cache.",
    });
  }

  if (SHA1_SAML_RE.test(active)) {
    findings.push({
      ruleId: "SM_DEPRECATED_SHA1_XMLDSIG_ALGORITHM",
      severity: "medium",
      title: "Deprecated `SHA-1` XMLDSig signature/digest algorithm configured instead of `SHA-256`",
      remediation: "Require `signatureAlgorithm: 'sha256'` and `digestAlgorithm: 'sha256'`.",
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
    hardenedSaml: buildHardenedSamlBlueprintBrowser(),
  };
}
