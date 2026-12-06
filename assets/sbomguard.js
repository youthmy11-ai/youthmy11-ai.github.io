import { validateLicenseKeyFormat } from "./checkout.js";

export function isSbomGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-SB-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const WEAK_SBOM_HASH_RE = /["']alg["']\s*:\s*["'](?:MD5|SHA-?1)["']/i;
const COSIGN_OR_SLSA_BYPASS_RE = /(?:--insecure-ignore-tlog|--insecure-ignore-sct|SLSA_VERIFIER_SKIP\s*=\s*true)/i;
const UNPINNED_PURL_RE = /["']purl["']\s*:\s*["']pkg:[a-z0-9_.-]+\/[a-z0-9_.\/-]+["']/i;
const EXPLOITABLE_VEX_RE = /["']state["']\s*:\s*["']exploitable["']/i;

export function buildHardenedSbomBlueprintBrowser() {
  return `// Hardened EU CRA / EO 14028 CycloneDX 1.6 SBOM + Pinned Cosign OIDC Rekor + SLSA v1.0
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "components": [
    {
      "name": "axios",
      "version": "1.7.9",
      "supplier": { "name": "Axios Project" },
      "purl": "pkg:npm/axios@1.7.9",
      "hashes": [{ "alg": "SHA-256", "content": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08" }]
    }
  ],
  "vulnerabilities": [
    { "id": "CVE-2026-1001", "analysis": { "state": "resolved" } }
  ]
}
cosign verify --certificate-identity-regexp="^https://github.com/acme/api/" --certificate-oidc-issuer="https://token.actions.githubusercontent.com" ghcr.io/acme/api@sha256:4b825dc642cb6eb9a060e54bf8d69288fbee4904`;
}

export function auditSbomCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (COSIGN_OR_SLSA_BYPASS_RE.test(active)) {
    findings.push({
      ruleId: "SB_COSIGN_TRANSPARENCY_LOG_OR_SLSA_BYPASS",
      severity: "critical",
      title: "Sigstore `cosign` skips Rekor transparency log (`--insecure-ignore-tlog`) or disables SLSA provenance check!",
      remediation: "Enforce Rekor transparency verification with `--certificate-identity-regexp`, `--certificate-oidc-issuer`, and `@sha256` digests.",
    });
  }

  if (WEAK_SBOM_HASH_RE.test(active)) {
    findings.push({
      ruleId: "SB_WEAK_MD5_OR_SHA1_COMPONENT_DIGEST",
      severity: "critical",
      title: "SBOM component uses collision-broken `MD5` or `SHA-1` hash violating EU CRA & US EO 14028 integrity rules!",
      remediation: "Emit cryptographic `SHA-256` or `SHA-512` component hashes across all CycloneDX 1.6 / SPDX 2.3 entries.",
    });
  }

  if (UNPINNED_PURL_RE.test(active)) {
    findings.push({
      ruleId: "SB_UNPINNED_PURL_MISSING_EXACT_VERSION",
      severity: "high",
      title: "Component Package URL (`purl`) omits exact `@version` pin, breaking deterministic CVE & VEX correlation!",
      remediation: "Pin every `purl` to an immutable version (e.g. `pkg:npm/axios@1.7.9`) and include `supplier` metadata.",
    });
  }

  if (EXPLOITABLE_VEX_RE.test(active)) {
    findings.push({
      ruleId: "SB_UNMITIGATED_EXPLOITABLE_VEX_ADVISORY",
      severity: "medium",
      title: "VEX document ships with active `analysis.state == \"exploitable\"` vulnerability in release artifact!",
      remediation: "Block release promotion until exploitable CVEs reach `\"resolved\"` or `\"not_affected\"`.",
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
    hardenedSbom: buildHardenedSbomBlueprintBrowser(),
  };
}
