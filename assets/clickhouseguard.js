import { validateLicenseKeyFormat } from "./checkout.js";

export function isClickHouseGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-CK-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const TABLE_FN_SSRF_RE = /\b(?:FROM|JOIN)\s+(?:url|file|jdbc|odbc|mysql|postgresql|hdfs)\s*\(/i;
const INTERPOLATED_CH_QUERY_RE = /query\s*:\s*`[^`]*\$\{/i;
const HEAVY_ALTER_MUTATION_RE = /ALTER\s+TABLE\s+[A-Za-z0-9_.]+\s+(?:UPDATE|DELETE)\b/i;
const UNBOUNDED_CH_MEMORY_RE = /max_memory_usage\s*[=:]\s*["']?0["']?/i;

export function buildHardenedClickHouseBlueprintBrowser() {
  return `// Hardened ClickHouse Driver: Typed {param:Type} Binding + ReplacingMergeTree + Read-Only Quota Profile
// Server config: disable url/file/jdbc table functions via remote_url_allow_hosts & readonly=2 profile
const rows = await ch.query({
  query: "SELECT event_date, count() FROM events WHERE org_id = {orgId:UUID} GROUP BY event_date",
  query_params: { orgId },
  clickhouse_settings: { readonly: "2", max_memory_usage: "2000000000", max_execution_time: 10 },
});
// Upserts handled append-only via ReplacingMergeTree(updated_at) instead of ALTER TABLE UPDATE`;
}

export function auditClickHouseCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("//"))
    .join("\n");

  const findings = [];

  if (TABLE_FN_SSRF_RE.test(active)) {
    findings.push({
      ruleId: "CK_TABLE_FUNCTION_URL_FILE_JDBC_OUTBOUND_SSRF",
      severity: "critical",
      title: "ClickHouse query invokes `url()`/`file()`/`jdbc()`/`mysql()` table function enabling Cloud IMDS SSRF & LFI!",
      remediation: "Revoke table-function privileges on analytics roles and lock `remote_url_allow_hosts`.",
    });
  }

  if (INTERPOLATED_CH_QUERY_RE.test(active)) {
    findings.push({
      ruleId: "CK_RAW_QUERY_STRING_INTERPOLATION_SQLI",
      severity: "critical",
      title: "ClickHouse client interpolates `${...}` into SQL instead of typed `{param:Type}` `query_params`!",
      remediation: "Bind tenant and filter inputs strictly via ClickHouse `{orgId:UUID}` / `{limit:UInt32}` `query_params`.",
    });
  }

  if (HEAVY_ALTER_MUTATION_RE.test(active)) {
    findings.push({
      ruleId: "CK_SYNCHRONOUS_ALTER_TABLE_MUTATION_IO_BOMB",
      severity: "high",
      title: "Row-level `ALTER TABLE ... UPDATE/DELETE` rewrites entire MergeTree parts causing disk I/O saturation!",
      remediation: "Use append-only `ReplacingMergeTree` / `CollapsingMergeTree` instead of row-level OLTP mutations.",
    });
  }

  if (UNBOUNDED_CH_MEMORY_RE.test(active)) {
    findings.push({
      ruleId: "CK_UNCLAMPED_MAX_MEMORY_USAGE_OOM",
      severity: "medium",
      title: "ClickHouse profile sets `max_memory_usage = 0`, allowing a single `GROUP BY` to OOM-kill the node!",
      remediation: "Enforce bounded `max_memory_usage` (e.g. 2–8 GB), `max_execution_time`, and `readonly=2` on tenant queries.",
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
    hardenedClickHouse: buildHardenedClickHouseBlueprintBrowser(),
  };
}
