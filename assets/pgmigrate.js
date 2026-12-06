import { validateLicenseKeyFormat } from "./checkout.js";

export function isPgMigratePro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-PG-") || upper.startsWith("FS-PRO-BUNDLE-");
}

export function rewriteZeroDowntimeSqlBrowser(sqlText) {
  let out = String(sqlText || "").trim();
  out = out.replace(
    /\bCREATE\s+(UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY\b)(?:IF\s+NOT\s+EXISTS\s+)?/gi,
    (_, uniq) => `CREATE ${uniq || ""}INDEX CONCURRENTLY IF NOT EXISTS `
  );
  out = out.replace(
    /ALTER\s+TABLE\s+(\S+)\s+ADD\s+CONSTRAINT\s+(\S+)\s+FOREIGN\s+KEY\s+([^;]+);/gi,
    (full, tbl, cname, rest) => {
      const cleanRest = rest.replace(/;$/, "");
      if (/not\s+valid/i.test(cleanRest)) return full;
      return `ALTER TABLE ${tbl} ADD CONSTRAINT ${cname} FOREIGN KEY ${cleanRest} NOT VALID;\nALTER TABLE ${tbl} VALIDATE CONSTRAINT ${cname};`;
    }
  );
  if (!/lock_timeout/i.test(out)) {
    out = `SET lock_timeout = '2s';\nSET statement_timeout = '30s';\n\n${out}`;
  }
  return `${out}\n`;
}

export function auditMigrationSqlBrowser(sqlText) {
  const cleaned = String(sqlText || "").replace(/--[^\r\n]*/g, "");
  const findings = [];

  if (/\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY\b)/i.test(cleaned)) {
    findings.push({
      ruleId: "PG_INDEX_WITHOUT_CONCURRENTLY",
      severity: "critical",
      title: "CREATE INDEX without CONCURRENTLY acquires SHARE lock blocking all INSERT/UPDATE/DELETE",
      remediation: "Use CREATE INDEX CONCURRENTLY IF NOT EXISTS outside an explicit transaction block.",
    });
  }

  for (const m of cleaned.matchAll(/ADD\s+CONSTRAINT\s+\S+\s+FOREIGN\s+KEY\s+([^;]+)/gi)) {
    if (!/not\s+valid/i.test(m[1])) {
      findings.push({
        ruleId: "PG_FOREIGN_KEY_WITHOUT_NOT_VALID",
        severity: "critical",
        title: "ADD CONSTRAINT FOREIGN KEY without NOT VALID locks both parent & child tables for full scan",
        remediation: "Add FOREIGN KEY ... NOT VALID first, then run ALTER TABLE ... VALIDATE CONSTRAINT separately.",
      });
    }
  }

  if (/ALTER\s+COLUMN\s+\S+\s+SET\s+NOT\s+NULL\b/i.test(cleaned) && !/not\s+valid/i.test(cleaned)) {
    findings.push({
      ruleId: "PG_SET_NOT_NULL_FULL_TABLE_SCAN",
      severity: "high",
      title: "ALTER COLUMN SET NOT NULL performs an ACCESS EXCLUSIVE full-table scan unless backed by a validated CHECK constraint",
      remediation: "Add CHECK (col IS NOT NULL) NOT VALID, VALIDATE CONSTRAINT, then SET NOT NULL.",
    });
  }

  if (/ALTER\s+COLUMN\s+\S+\s+(?:SET\s+DATA\s+)?TYPE\b/i.test(cleaned)) {
    findings.push({
      ruleId: "PG_ALTER_COLUMN_TYPE_TABLE_REWRITE",
      severity: "critical",
      title: "ALTER COLUMN TYPE rewrites the entire heap table under an ACCESS EXCLUSIVE lock",
      remediation: "Use expand-and-contract (add new column, dual-write/backfill in batches, swap).",
    });
  }

  if (cleaned.trim() && !/lock_timeout/i.test(cleaned)) {
    findings.push({
      ruleId: "PG_MISSING_LOCK_TIMEOUT_GUARD",
      severity: "medium",
      title: "Migration omits SET lock_timeout = '2s' (queued ACCESS EXCLUSIVE lock blocks all subsequent SELECTs!)",
      remediation: "Prepend SET lock_timeout = '2s'; so DDL aborts fast instead of queueing behind long queries.",
    });
  }

  const weights = { critical: 35, high: 20, medium: 10 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    findings,
    zeroDowntimeSql: rewriteZeroDowntimeSqlBrowser(sqlText),
  };
}
