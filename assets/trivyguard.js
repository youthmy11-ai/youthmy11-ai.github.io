import { validateLicenseKeyFormat } from "./checkout.js";

export function isTrivyGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-TY-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const EXIT_CODE_ZERO_BYPASS_RE = /(?:exit-code\s*[:=]\s*['"]?0['"]?|--exit-code\s+0\b|fail-build\s*:\s*['"]?false['"]?)/i;
const UNEXPIRING_CVE_IGNORE_RE = /^\s*CVE-\d{4}-\d{4,7}(?![^\r\n]*\bexp:\d{4}-\d{2}-\d{2})/im;
const SKIP_DB_UPDATE_OR_IGNORE_UNFIXED_RE = /(?:skip-db-update\s*:\s*true|--skip-db-update\b|ignore-unfixed\s*:\s*true)/i;
const SCANNERS_BLOCK_RE = /(?:scanners|security-checks)\s*:/i;
const SECRET_SCANNER_PRESENT_RE = /\bsecret\b/i;

export function buildHardenedTrivyBlueprintBrowser() {
  return `exit-code: 1
severity: [CRITICAL, HIGH]
scanners: [vuln, secret, misconfig]
# .trivyignore — time-bounded exception
CVE-2024-21626 exp:2026-12-31`;
}

export function auditTrivyCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (EXIT_CODE_ZERO_BYPASS_RE.test(raw)) {
    findings.push({
      ruleId: "TY_EXIT_CODE_ZERO_NON_BLOCKING_CRITICAL_CVE_GATE",
      severity: "critical",
      title: "Trivy / Grype sets `exit-code: 0` or `fail-build: false`, allowing CRITICAL container CVEs to ship to production!",
      remediation: "Set `exit-code: 1` (or `fail-build: true`) on `CRITICAL,HIGH` severities in CI.",
    });
  }

  if (UNEXPIRING_CVE_IGNORE_RE.test(raw)) {
    findings.push({
      ruleId: "TY_PERMANENT_TRIVYIGNORE_CVE_WITHOUT_EXPIRY_DATE",
      severity: "critical",
      title: "`.trivyignore` suppresses `CVE-YYYY-NNNN` permanently without an `exp:YYYY-MM-DD` review deadline!",
      remediation: "Attach `exp:YYYY-MM-DD` (<= 30 days) to every `.trivyignore` entry so temporary waivers auto-expire.",
    });
  }

  if (SKIP_DB_UPDATE_OR_IGNORE_UNFIXED_RE.test(raw)) {
    findings.push({
      ruleId: "TY_SKIP_DB_UPDATE_STALE_FEED_OR_BLIND_IGNORE_UNFIXED",
      severity: "high",
      title: "Scanner sets `skip-db-update: true` (blind to newly disclosed zero-days) or globally hides unfixed base-image CVEs!",
      remediation: "Refresh the Trivy vulnerability DB from GHCR/airgap mirror every CI run and audit unfixed base OS CVEs.",
    });
  }

  if (SCANNERS_BLOCK_RE.test(raw) && !SECRET_SCANNER_PRESENT_RE.test(raw)) {
    findings.push({
      ruleId: "TY_SCANNERS_OMIT_CONTAINER_LAYER_SECRET_AND_MISCONFIG",
      severity: "medium",
      title: "`scanners:` / `security-checks:` runs `vuln` only, omitting baked-in image layer `secret` and `misconfig` scans!",
      remediation: "Enable `scanners: [vuln, secret, misconfig]` to catch leaked credentials inside Docker image layers.",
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
    safeBlueprint: buildHardenedTrivyBlueprintBrowser(),
  };
}
