import { validateLicenseKeyFormat } from "./checkout.js";

export function isDatabricksGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-DB-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const DBFS_MOUNT_OR_PASSTHROUGH_RE = /(?:dbutils\.fs\.mount\s*\(|spark\.databricks\.passthrough\.enabled\s+true)/i;
const DBFS_INIT_SCRIPT_RE = /dbfs:\/databricks\/init|"dbfs"\s*:\s*\{\s*"destination"/i;
const SPARK_SQL_INTERP_RE = /spark\.sql\s*\(\s*(?:f['"]|['"`][^\r\n]*\$\{|['"][^\r\n]*\+\s*[a-zA-Z_]|['"][^\r\n]*\.format\s*\()/i;
const NO_AUTOTERM_OR_ISOLATION_RE = /(?:"autotermination_minutes"\s*:\s*0|"data_security_mode"\s*:\s*"NONE")/i;

export function buildHardenedDatabricksBlueprintBrowser() {
  return `# { "autotermination_minutes": 20, "data_security_mode": "USER_ISOLATION", "init_scripts": [{"volumes": {"destination": "/Volumes/main/ops/scripts/bootstrap.sh"}}] }
df = spark.sql(
    "SELECT invoice_id, total_cents FROM main.finance.ledger WHERE tenant_id = :tenant",
    args={"tenant": tenant_arg},
)`;
}

export function auditDatabricksCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (DBFS_MOUNT_OR_PASSTHROUGH_RE.test(raw)) {
    findings.push({
      ruleId: "DB_DBFS_ROOT_MOUNT_OR_LEGACY_CREDENTIAL_PASSTHROUGH",
      severity: "critical",
      title: "Notebook uses legacy `dbutils.fs.mount()` or credential passthrough instead of Unity Catalog External Locations!",
      remediation: "Migrate `/mnt/*` DBFS mounts to Unity Catalog Storage Credentials and External Locations.",
    });
  }

  if (DBFS_INIT_SCRIPT_RE.test(raw)) {
    findings.push({
      ruleId: "DB_LEGACY_GLOBAL_OR_DBFS_INIT_SCRIPT_TAKEOVER",
      severity: "critical",
      title: "Cluster loads init scripts from shared `dbfs:/databricks/init`, enabling cross-user cluster privilege escalation!",
      remediation: "Store cluster init scripts inside ACL-locked Unity Catalog Volumes (`/Volumes/...`).",
    });
  }

  if (SPARK_SQL_INTERP_RE.test(raw)) {
    findings.push({
      ruleId: "DB_SPARK_SQL_FSTRING_INTERPOLATION_INJECTION",
      severity: "high",
      title: "`spark.sql()` interpolates f-string / concatenated input without `:param` named parameter markers!",
      remediation: "Pass named markers `:param` to `spark.sql(..., args={'param': value})`.",
    });
  }

  if (NO_AUTOTERM_OR_ISOLATION_RE.test(raw)) {
    findings.push({
      ruleId: "DB_CLUSTER_NO_AUTOTERMINATION_OR_DATA_SECURITY_NONE",
      severity: "medium",
      title: "Databricks cluster sets `autotermination_minutes: 0` (runaway DBU/GPU burn) or `data_security_mode: NONE`!",
      remediation: "Enforce `autotermination_minutes <= 30` via Cluster Policies and set `data_security_mode: USER_ISOLATION`.",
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
    safeBlueprint: buildHardenedDatabricksBlueprintBrowser(),
  };
}
