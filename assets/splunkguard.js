import { validateLicenseKeyFormat } from "./checkout.js";

export function isSplunkGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-SN-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const SPL_SCRIPT_RCE_RE = /\|\s*(?:runshellscript|script\s+python)\b/i;
const UNBOUNDED_INDEX_ALLTIME_RE = /(?:index\s*=\s*\*|earliest\s*=\s*0\b|earliest\s*=\s*1\b)/i;
const UNMASKED_SIEM_SECRET_RE = /(?:Authorization:\s*Bearer|api_key|client_secret)/i;
const SEDCMD_PRESENT_RE = /SEDCMD-/i;
const SUBSEARCH_JOIN_OOM_RE = /\|\s*(?:join\b[^\r\n]*\bmax\s*=\s*0|transaction\b(?![^\r\n]*maxspan=))/i;

export function buildHardenedSplunkBlueprintBrowser() {
  return `# [prod_api_logs]
# SEDCMD-redact_bearer = s/Authorization:\\s*Bearer\\s+[A-Za-z0-9._-]+/Authorization: Bearer [REDACTED]/g
| tstats count from datamodel=Authentication where earliest=-15m@m latest=now by Authentication.user, Authentication.src
| where count > 25`;
}

export function auditSplunkCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (SPL_SCRIPT_RCE_RE.test(raw)) {
    findings.push({
      ruleId: "SN_SPL_RUNSHELLSCRIPT_COMMAND_INJECTION_RCE",
      severity: "critical",
      title: "Splunk SPL alert invokes deprecated `| runshellscript` / `| script`, passing untrusted `$result.*$` tokens to OS shell!",
      remediation: "Disable `runshellscript` and migrate alerts to parameterized modular webhook actions.",
    });
  }

  if (UNBOUNDED_INDEX_ALLTIME_RE.test(raw)) {
    findings.push({
      ruleId: "SN_WILDCARD_INDEX_OR_ALL_TIME_EARLIEST_ZERO_SCAN",
      severity: "critical",
      title: "SPL query scans `index=*` or `earliest=0` (All Time), triggering petabyte indexer I/O & SVC FinOps exhaustion!",
      remediation: "Pin explicit `index=<name>` and bounded time windows (`earliest=-15m@m latest=now`) or `| tstats`.",
    });
  }

  if (!SEDCMD_PRESENT_RE.test(raw) && UNMASKED_SIEM_SECRET_RE.test(raw)) {
    findings.push({
      ruleId: "SN_CLEARTEXT_BEARER_OR_SECRET_INGESTED_WITHOUT_SEDCMD",
      severity: "high",
      title: "Bearer JWTs / API keys indexed into Splunk buckets without index-time `props.conf` `SEDCMD-` redaction!",
      remediation: "Configure Heavy Forwarder / Edge Processor `SEDCMD-redact` rules before events hit disk.",
    });
  }

  if (SUBSEARCH_JOIN_OOM_RE.test(raw)) {
    findings.push({
      ruleId: "SN_UNBOUNDED_JOIN_MAX0_OR_TRANSACTION_SEARCH_HEAD_OOM",
      severity: "medium",
      title: "SPL uses `| join max=0` or unbounded `| transaction` without `maxspan`, exhausting Search Head RAM!",
      remediation: "Replace `| join` / `| transaction` with streaming `| stats values(*) by key` or `| lookup`.",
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
    safeBlueprint: buildHardenedSplunkBlueprintBrowser(),
  };
}
