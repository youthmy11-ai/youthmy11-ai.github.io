import { validateLicenseKeyFormat } from "./checkout.js";

export function isOracleGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-OR-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const PLSQL_DEFINER_CONCAT_SQLI_RE = /CREATE\s+(?:OR\s+REPLACE\s+)?(?:PROCEDURE|FUNCTION|PACKAGE)(?![\s\S]{0,220}?AUTHID\s+CURRENT_USER)[\s\S]{0,500}?EXECUTE\s+IMMEDIATE\s+[^\r\n;]*\|\|/i;
const ORACLE_DBA_OR_ANY_GRANT_RE = /GRANT\s+[^\r\n;]*(?:\bDBA\b|\bSYSDBA\b|\bSELECT\s+ANY\s+TABLE\b|\bEXECUTE\s+ANY\s+PROCEDURE\b|\bALTER\s+ANY\b)/i;
const UTL_NETWORK_WILDCARD_RE = /(?:DBMS_NETWORK_ACL_ADMIN[\s\S]{0,240}?host\s*=>\s*'\*'|GRANT\s+EXECUTE\s+ON\s+(?:SYS\.)?(?:UTL_HTTP|UTL_TCP|UTL_SMTP|UTL_FILE)\s+TO\s+PUBLIC)/i;
const UNLIMITED_LOGIN_PROFILE_RE = /(?:FAILED_LOGIN_ATTEMPTS\s+UNLIMITED|SEC_CASE_SENSITIVE_LOGON\s*=\s*FALSE)/i;

export function buildHardenedOracleBlueprintBrowser() {
  return `GRANT CREATE SESSION TO app_runtime;
ALTER PROFILE DEFAULT LIMIT FAILED_LOGIN_ATTEMPTS 5 PASSWORD_LOCK_TIME 1;

CREATE OR REPLACE PROCEDURE purge_tenant_orders(p_tenant VARCHAR2)
  AUTHID CURRENT_USER
AS
BEGIN
  EXECUTE IMMEDIATE 'DELETE FROM orders WHERE tenant_code = :1' USING p_tenant;
END;
/`;
}

export function auditOracleCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (PLSQL_DEFINER_CONCAT_SQLI_RE.test(raw)) {
    findings.push({
      ruleId: "OR_AUTHID_DEFINER_EXECUTE_IMMEDIATE_SQLI_ESCALATION",
      severity: "critical",
      title: "PL/SQL unit defaults to `AUTHID DEFINER` (owner rights) and concatenates `EXECUTE IMMEDIATE` via `||`!",
      remediation: "Declare `AUTHID CURRENT_USER` (invoker rights) and bind variables via `EXECUTE IMMEDIATE ... USING :1`.",
    });
  }

  if (ORACLE_DBA_OR_ANY_GRANT_RE.test(raw)) {
    findings.push({
      ruleId: "OR_EXCESSIVE_DBA_OR_ANY_SYSTEM_PRIVILEGE_GRANT",
      severity: "critical",
      title: "`GRANT DBA` or `SELECT ANY TABLE` / `EXECUTE ANY PROCEDURE` issued to application runtime schema!",
      remediation: "Revoke `DBA`/`* ANY *` system privileges and grant object-level access on explicit views/tables.",
    });
  }

  if (UTL_NETWORK_WILDCARD_RE.test(raw)) {
    findings.push({
      ruleId: "OR_WILDCARD_NETWORK_ACL_OR_PUBLIC_UTL_HTTP_SSRF",
      severity: "high",
      title: "`DBMS_NETWORK_ACL_ADMIN` opens `host => '*'` or grants `UTL_HTTP`/`UTL_TCP`/`UTL_FILE` to `PUBLIC`!",
      remediation: "Restrict `APPEND_HOST_ACE` to exact HTTPS hostnames/ports and revoke `PUBLIC` `UTL_*` grants.",
    });
  }

  if (UNLIMITED_LOGIN_PROFILE_RE.test(raw)) {
    findings.push({
      ruleId: "OR_FAILED_LOGIN_ATTEMPTS_UNLIMITED_BRUTE_FORCE",
      severity: "medium",
      title: "Oracle profile sets `FAILED_LOGIN_ATTEMPTS UNLIMITED` or disables case-sensitive password verification!",
      remediation: "Enforce CIS Oracle benchmark `FAILED_LOGIN_ATTEMPTS 5` and `PASSWORD_LOCK_TIME 1`.",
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
    safeBlueprint: buildHardenedOracleBlueprintBrowser(),
  };
}
