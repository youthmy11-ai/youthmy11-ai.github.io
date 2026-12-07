import { validateLicenseKeyFormat } from "./checkout.js";

export function isMysqlGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-MX-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const LOCAL_INFILE_ON_RE = /local[_-]infile\s*=\s*(?:1|ON|TRUE)\b/i;
const SECURE_FILE_PRIV_EMPTY_RE = /secure[_-]file[_-]priv\s*=\s*(?:""|''|\s*(?:\r?\n|$))/i;
const WILDCARD_SUPER_OR_ROOT_HOST_RE = /(?:'root'\s*@\s*'%'|GRANT\s+ALL(?:\s+PRIVILEGES)?\s+ON\s+\*\.\*\s+TO\b)/i;
const PUBLIC_BIND_MYSQL_RE = /bind-address\s*=\s*0\.0\.0\.0/i;
const REQUIRE_SECURE_TRANSPORT_RE = /require_secure_transport\s*=\s*(?:1|ON|TRUE)\b/i;

export function buildHardenedMysqlBlueprintBrowser() {
  return `[mysqld]
bind-address = 127.0.0.1
local_infile = OFF
secure_file_priv = /var/lib/mysql-files
require_secure_transport = ON

CREATE USER 'app_user'@'10.20.0.%' IDENTIFIED WITH caching_sha2_password REQUIRE TLS;
GRANT SELECT, INSERT, UPDATE ON prod_ledger.* TO 'app_user'@'10.20.0.%';`;
}

export function auditMysqlCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (LOCAL_INFILE_ON_RE.test(raw)) {
    findings.push({
      ruleId: "MX_LOCAL_INFILE_ENABLED_ARBITRARY_CLIENT_FILE_READ",
      severity: "critical",
      title: "MySQL / MariaDB sets `local_infile = ON / 1`, allowing rogue servers or SQLi `LOAD DATA LOCAL INFILE` file theft!",
      remediation: "Set `local_infile = OFF` in `[mysqld]` and disable `allowLoadLocalInfile` in JDBC/MySQL drivers.",
    });
  }

  if (SECURE_FILE_PRIV_EMPTY_RE.test(raw)) {
    findings.push({
      ruleId: "MX_SECURE_FILE_PRIV_EMPTY_UNRESTRICTED_INTO_OUTFILE",
      severity: "critical",
      title: "`secure_file_priv = \"\"` allows SQLi `SELECT ... INTO OUTFILE / INTO DUMPFILE` writes anywhere on the OS filesystem!",
      remediation: "Set `secure_file_priv = NULL` (disable file import/export) or lock to `/var/lib/mysql-files`.",
    });
  }

  if (WILDCARD_SUPER_OR_ROOT_HOST_RE.test(raw)) {
    findings.push({
      ruleId: "MX_ROOT_AT_PERCENT_OR_GRANT_ALL_ON_STAR_STAR",
      severity: "high",
      title: "DDL creates `'root'@'%'` or issues `GRANT ALL PRIVILEGES ON *.*`, granting global superuser access across hosts!",
      remediation: "Scope application accounts to explicit schemas (`prod_db.*`) and private subnet CIDRs without `WITH GRANT OPTION`.",
    });
  }

  if (PUBLIC_BIND_MYSQL_RE.test(raw) && !REQUIRE_SECURE_TRANSPORT_RE.test(raw)) {
    findings.push({
      ruleId: "MX_PUBLIC_0_0_0_0_BIND_MISSING_REQUIRE_SECURE_TRANSPORT",
      severity: "medium",
      title: "`mysqld` binds `0.0.0.0:3306` without `require_secure_transport = ON`, allowing cleartext credential sniffing!",
      remediation: "Bind `127.0.0.1` / private VPC subnet and enforce `require_secure_transport = ON` + `REQUIRE TLS`.",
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
    safeBlueprint: buildHardenedMysqlBlueprintBrowser(),
  };
}
