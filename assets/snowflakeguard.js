import { validateLicenseKeyFormat } from "./checkout.js";

export function isSnowflakeGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-SW-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const ACCOUNTADMIN_OR_OWNER_RE = /(?:\bGRANT\s+ROLE\s+ACCOUNTADMIN\s+TO\b|\bEXECUTE\s+AS\s+OWNER\b)/i;
const EXEC_IMMEDIATE_CONCAT_RE = /EXECUTE\s+IMMEDIATE\s+[^\r\n;]*\|\|/i;
const WAREHOUSE_NO_SUSPEND_RE = /(?:AUTO_SUSPEND\s*=\s*(?:0|NULL)\b|CREATE\s+(?:OR\s+REPLACE\s+)?WAREHOUSE\b(?![\s\S]{0,400}\bRESOURCE_MONITOR\s*=))/i;
const WILDCARD_EGRESS_OR_PASSWORD_USER_RE = /(?:VALUE_LIST\s*=\s*\([^\)]*(?:0\.0\.0\.0|\*:443)[^\)]*\)|\bCREATE\s+(?:OR\s+REPLACE\s+)?USER\b[\s\S]{0,200}?\bPASSWORD\s*=\s*['"])/i;

export function buildHardenedSnowflakeBlueprintBrowser() {
  return `-- Hardened Zero-Trust Snowflake RBAC + RSA Service User + Resource Monitor + Parameterized EXECUTE AS CALLER
CREATE ROLE IF NOT EXISTS ETL_INGEST_ROLE;
CREATE USER IF NOT EXISTS etl_bot
  TYPE = SERVICE
  RSA_PUBLIC_KEY = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...'
  DEFAULT_ROLE = ETL_INGEST_ROLE;
GRANT ROLE ETL_INGEST_ROLE TO USER etl_bot;

CREATE RESOURCE MONITOR IF NOT EXISTS ETL_DAILY_CAP WITH CREDIT_QUOTA = 50 TRIGGERS ON 100 PERCENT DO SUSPEND_IMMEDIATE;
CREATE WAREHOUSE IF NOT EXISTS ETL_WH WITH
  WAREHOUSE_SIZE = 'SMALL'
  AUTO_SUSPEND = 60
  AUTO_RESUME = TRUE
  RESOURCE_MONITOR = ETL_DAILY_CAP;

CREATE NETWORK RULE IF NOT EXISTS stripe_egress_rule
  TYPE = HOST_PORT
  MODE = EGRESS
  VALUE_LIST = ('api.stripe.com:443');

CREATE OR REPLACE PROCEDURE purge_tenant(TENANT_ID VARCHAR)
RETURNS VARCHAR
LANGUAGE SQL
EXECUTE AS CALLER
AS
$$
BEGIN
  EXECUTE IMMEDIATE 'DELETE FROM ANALYTICS.ORDERS WHERE TENANT_ID = ?' USING (TENANT_ID);
  RETURN 'OK';
END;
$$;`;
}

export function auditSnowflakeCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("--"))
    .join("\n");
  const findings = [];

  if (ACCOUNTADMIN_OR_OWNER_RE.test(active)) {
    findings.push({
      ruleId: "SW_ACCOUNTADMIN_GRANT_OR_EXECUTE_AS_OWNER_ESCALATION",
      severity: "critical",
      title: "Snowflake DDL grants `ACCOUNTADMIN` to workload user/role or declares `EXECUTE AS OWNER` stored procedure!",
      remediation: "Bind workloads to custom least-privilege functional roles and declare stored procedures `EXECUTE AS CALLER`.",
    });
  }

  if (EXEC_IMMEDIATE_CONCAT_RE.test(active)) {
    findings.push({
      ruleId: "SW_EXECUTE_IMMEDIATE_STRING_CONCAT_SQL_INJECTION",
      severity: "critical",
      title: "Snowflake Scripting `EXECUTE IMMEDIATE` concatenates dynamic SQL via `||` without `USING (...)` bind parameters!",
      remediation: "Parameterize values with `?` placeholders + `USING (arg)` and wrap dynamic object identifiers in `IDENTIFIER(?)`.",
    });
  }

  if (WAREHOUSE_NO_SUSPEND_RE.test(active)) {
    findings.push({
      ruleId: "SW_WAREHOUSE_DISABLE_AUTO_SUSPEND_OR_NO_RESOURCE_MONITOR",
      severity: "high",
      title: "Snowflake Warehouse sets `AUTO_SUSPEND = 0/NULL` or omits `RESOURCE_MONITOR` credit hard-stop!",
      remediation: "Set `AUTO_SUSPEND = 60` and attach a `RESOURCE_MONITOR` with `DO SUSPEND_IMMEDIATE` credit quota.",
    });
  }

  if (WILDCARD_EGRESS_OR_PASSWORD_USER_RE.test(active)) {
    findings.push({
      ruleId: "SW_WILDCARD_NETWORK_EGRESS_OR_LEGACY_PASSWORD_USER",
      severity: "medium",
      title: "External Access Network Rule allows `0.0.0.0/*` egress or `CREATE USER` provisions static single-factor `PASSWORD`!",
      remediation: "Pin egress `VALUE_LIST` to exact `FQDN:443` endpoints and provision `TYPE = SERVICE` users with `RSA_PUBLIC_KEY`.",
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
    safeBlueprint: buildHardenedSnowflakeBlueprintBrowser(),
  };
}
