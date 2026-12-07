import { validateLicenseKeyFormat } from "./checkout.js";

export function isBigQueryGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-BQ-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const PUBLIC_DATASET_IAM_RE = /(?:\ballAuthenticatedUsers\b|\ballUsers\b)/i;
const EXEC_IMMEDIATE_SQLI_RE = /EXECUTE\s+IMMEDIATE\s+(?:FORMAT\s*\(|[^\r\n;]*\|\|)/i;
const SCAN_CAP_MISSING_RE = /(?:PARTITION\s+BY\b(?![\s\S]{0,300}?require_partition_filter\s*=\s*true)|client\.query\s*\((?![^\)]*maximum_bytes_billed))/i;
const UNMASKED_PII_OR_EXTERNAL_RE = /(?:EXTERNAL_QUERY\s*\(|\bssn\s+STRING\b(?![^\r\n]*policy_tags))/i;

export function buildHardenedBigQueryBlueprintBrowser() {
  return `-- group_by_email = "data-analysts@acme.io"
-- job_config = bigquery.QueryJobConfig(maximum_bytes_billed=10_000_000_000)
CREATE TABLE analytics.customer_events (
  event_ts TIMESTAMP,
  ssn STRING OPTIONS (policy_tags = ['projects/acme/locations/us/taxonomies/1/policyTags/pii_ssn'])
)
PARTITION BY DATE(event_ts)
OPTIONS (
  require_partition_filter = true,
  kms_key_name = 'projects/acme/locations/us/keyRings/bq/cryptoKeys/warehouse'
);

EXECUTE IMMEDIATE "SELECT event_ts FROM analytics.customer_events WHERE DATE(event_ts) = CURRENT_DATE() AND tenant = @t"
USING tenant_arg AS t;`;
}

export function auditBigQueryCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (PUBLIC_DATASET_IAM_RE.test(raw)) {
    findings.push({
      ruleId: "BQ_ALL_AUTHENTICATED_USERS_PUBLIC_DATASET_EXPOSURE",
      severity: "critical",
      title: "BigQuery dataset/table grants `allAuthenticatedUsers` or `allUsers` IAM access (readable by any Google account)!",
      remediation: "Bind dataset IAM strictly to corporate Google Workspace groups or dedicated ServiceAccounts.",
    });
  }

  if (EXEC_IMMEDIATE_SQLI_RE.test(raw)) {
    findings.push({
      ruleId: "BQ_EXECUTE_IMMEDIATE_STRING_CONCAT_OR_FORMAT_SQLI",
      severity: "critical",
      title: "BigQuery `EXECUTE IMMEDIATE` concatenates SQL via `||` or `FORMAT()` without `USING @param`!",
      remediation: "Use `@param` placeholders inside `EXECUTE IMMEDIATE` and bind inputs via `USING arg AS param`.",
    });
  }

  if (SCAN_CAP_MISSING_RE.test(raw)) {
    findings.push({
      ruleId: "BQ_MISSING_PARTITION_FILTER_OR_MAX_BYTES_BILLED_CAP",
      severity: "high",
      title: "Partitioned table omits `require_partition_filter = true` or `client.query()` omits `maximum_bytes_billed` ($6.25/TB FinOps shock)!",
      remediation: "Enable `OPTIONS(require_partition_filter = true)` and pass `QueryJobConfig(maximum_bytes_billed=...)`.",
    });
  }

  if (UNMASKED_PII_OR_EXTERNAL_RE.test(raw)) {
    findings.push({
      ruleId: "BQ_EXTERNAL_QUERY_FEDERATION_OR_PII_WITHOUT_POLICY_TAGS",
      severity: "medium",
      title: "Federated `EXTERNAL_QUERY` or PII column declared without Data Catalog `policy_tags` & Cloud KMS CMEK!",
      remediation: "Attach Data Catalog `policy_tags` with Dynamic Data Masking and configure `kms_key_name`.",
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
    safeBlueprint: buildHardenedBigQueryBlueprintBrowser(),
  };
}
