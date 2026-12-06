import { validateLicenseKeyFormat } from "./checkout.js";

const SQL_KEYWORDS = new Set([
  "SELECT",
  "FROM",
  "WHERE",
  "AND",
  "OR",
  "NOT",
  "IN",
  "IS",
  "NULL",
  "ORDER",
  "BY",
  "GROUP",
  "HAVING",
  "LIMIT",
  "OFFSET",
  "ASC",
  "DESC",
  "JOIN",
  "LEFT",
  "RIGHT",
  "INNER",
  "OUTER",
  "ON",
  "AS",
  "BETWEEN",
  "LIKE",
  "ILIKE",
  "TRUE",
  "FALSE",
]);

export function isSqlExplainPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-SE-") || upper.startsWith("FS-PRO-BUNDLE-");
}

function stripColAlias(tok) {
  let s = String(tok || "").trim().replace(/^[`"\[\]]+|[`"\[\]]+$/g, "");
  if (s.includes(".")) {
    s = s.split(".").pop().replace(/^[`"\[\]]+|[`"\[\]]+$/g, "");
  }
  return s;
}

function uniqueCols(seq) {
  const seen = new Set();
  const out = [];
  for (const c of seq) {
    const low = c.toLowerCase();
    if (c && !seen.has(low) && !SQL_KEYWORDS.has(c.toUpperCase())) {
      seen.add(low);
      out.push(c);
    }
  }
  return out;
}

export function buildEsrIndexDdl(dialect, tableName, cols) {
  if (!tableName || !cols || cols.length === 0 || tableName === "unknown_table") {
    return "-- No composite B-Tree index required or insufficient predicate columns.";
  }
  const safeTbl = tableName.replace(/[^a-zA-Z0-9_]/g, "");
  const colSlug = cols
    .slice(0, 4)
    .map((c) => c.split(/\s+/)[0].replace(/[^a-zA-Z0-9_]/g, ""))
    .join("_");
  const idxName = `idx_${safeTbl}_${colSlug}`.slice(0, 60);
  const colsSql = cols.join(", ");
  const d = String(dialect || "postgres").toLowerCase();
  if (d === "mysql") {
    return `CREATE INDEX ${idxName} ON ${tableName} (${colsSql}) ALGORITHM=INPLACE LOCK=NONE;`;
  }
  if (d === "sqlite") {
    return `CREATE INDEX IF NOT EXISTS ${idxName} ON ${tableName} (${colsSql});`;
  }
  return `CREATE INDEX CONCURRENTLY IF NOT EXISTS ${idxName} ON ${tableName} (${colsSql});`;
}

export function deduplicateIndexColumnsBrowser(tableColsPairs) {
  const byTable = new Map();
  for (const [tbl, cols] of tableColsPairs) {
    if (!tbl || !cols || !cols.length || tbl === "unknown_table") continue;
    if (!byTable.has(tbl)) byTable.set(tbl, []);
    byTable.get(tbl).push(cols);
  }
  const kept = [];
  for (const [tbl, lists] of [...byTable.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const ordered = lists.slice().sort((a, b) => b.length - a.length);
    const chosen = [];
    for (const cand of ordered) {
      const candLow = cand.map((c) => c.toLowerCase());
      const isPrefix = chosen.some(
        (ex) => ex.length >= cand.length && candLow.every((v, idx) => ex[idx].toLowerCase() === v)
      );
      if (!isPrefix) chosen.push(cand);
    }
    for (const c of chosen) kept.push([tbl, c]);
  }
  return kept;
}

export function analyzeSqlQueryBrowser(sqlText, dialect = "postgres", explainText = "") {
  const cleaned = String(sqlText || "").replace(/--[^\r\n]*/g, " ").trim();
  const compact = cleaned.replace(/\s+/g, " ");
  const upper = compact.toUpperCase();
  const findings = [];

  if (/^(UPDATE|DELETE)\b/.test(upper) && !upper.includes(" WHERE ")) {
    findings.push({
      severity: "CRITICAL",
      code: "UNBOUNDED_MUTATION_NO_WHERE",
      detail: "UPDATE/DELETE has no WHERE clause and will mutate or wipe the entire table!",
      remediation: "Add an explicit WHERE primary-key or tenant_id filter.",
    });
  }

  const mTbl =
    compact.match(/\bFROM\s+([a-zA-Z0-9_."`\[\]]+)/i) ||
    compact.match(/\bUPDATE\s+([a-zA-Z0-9_."`\[\]]+)/i) ||
    compact.match(/\bINTO\s+([a-zA-Z0-9_."`\[\]]+)/i);
  const tableName = mTbl ? stripColAlias(mTbl[1]) : "unknown_table";

  if (/\bSELECT\s+\*/i.test(compact)) {
    findings.push({
      severity: "WARN",
      code: "SELECT_STAR_BLOCKS_COVERING_INDEX",
      detail: "SELECT * fetches wide heap rows and prevents Index-Only Scans.",
      remediation: "Project only needed columns (and use PostgreSQL INCLUDE (...) for covering reads).",
    });
  }

  const fnRe = /\b(LOWER|UPPER|DATE|YEAR|MONTH|CAST|COALESCE|TRIM)\s*\(\s*([a-zA-Z0-9_.]+)\s*\)\s*=/gi;
  let mFn;
  while ((mFn = fnRe.exec(compact)) !== null) {
    const fnName = mFn[1].toUpperCase();
    const col = stripColAlias(mFn[2]);
    findings.push({
      severity: "HIGH",
      code: "NON_SARGABLE_FUNCTION_WRAP",
      detail: `Wrapping '${col}' in ${fnName}(...) disables standard B-Tree seeks.`,
      remediation: `Create an expression index ON ${tableName} (${fnName}(${col})) or normalize on write.`,
    });
  }

  if (/\bI?LIKE\s+'%[^']*'/i.test(compact)) {
    findings.push({
      severity: "HIGH",
      code: "LEADING_WILDCARD_LIKE",
      detail: "Leading wildcard LIKE '%...' forces a full B-Tree/heap scan.",
      remediation: "Use PostgreSQL pg_trgm GIN index or Full-Text Search (tsvector / SQLite FTS5).",
    });
  }

  const mOff = compact.match(/\bOFFSET\s+(\d+)/i);
  if (mOff && Number(mOff[1]) >= 1000) {
    findings.push({
      severity: "HIGH",
      code: "DEEP_OFFSET_PAGINATION",
      detail: `OFFSET ${mOff[1]} scans and discards ${mOff[1]} rows per request.`,
      remediation: "Switch to O(log N) keyset cursor pagination: WHERE (created_at, id) < (:ts, :id).",
    });
  }

  if (/\bNOT\s+IN\s*\(\s*SELECT\b/i.test(compact)) {
    findings.push({
      severity: "HIGH",
      code: "NOT_IN_SUBQUERY_NULL_TRAP",
      detail: "NOT IN (SELECT ...) returns 0 rows if the subquery emits a single NULL.",
      remediation: "Rewrite as NOT EXISTS (SELECT 1 FROM ... WHERE ...).",
    });
  }

  const mWhere = compact.match(/\bWHERE\b(.*?)(?:\bGROUP\s+BY\b|\bORDER\s+BY\b|\bLIMIT\b|\bOFFSET\b|;|$)/i);
  const whereBody = mWhere ? mWhere[1] : "";

  const eqRaw = [];
  const eqRe = /([a-zA-Z_][a-zA-Z0-9_.]*)\s*(?:=|\bIN\s*\()/gi;
  let mEq;
  while ((mEq = eqRe.exec(whereBody)) !== null) {
    eqRaw.push(stripColAlias(mEq[1]));
  }

  const rangeRaw = [];
  const rngRe = /([a-zA-Z_][a-zA-Z0-9_.]*)\s*(?:>=|<=|!=|<>|>|<|\bBETWEEN\b|\bI?LIKE\s+'[^%][^']*')/gi;
  let mRng;
  while ((mRng = rngRe.exec(whereBody)) !== null) {
    rangeRaw.push(stripColAlias(mRng[1]));
  }

  const equalityCols = uniqueCols(eqRaw);
  const eqSet = new Set(equalityCols.map((c) => c.toLowerCase()));
  const rangeCols = uniqueCols(rangeRaw).filter((c) => !eqSet.has(c.toLowerCase()));

  const sortCols = [];
  const mOrd = compact.match(/\bORDER\s+BY\b(.*?)(?:\bLIMIT\b|\bOFFSET\b|;|$)/i);
  if (mOrd) {
    for (const part of mOrd[1].split(",")) {
      const toks = part.trim().split(/\s+/).filter(Boolean);
      if (!toks.length) continue;
      const col = stripColAlias(toks[0]);
      if (!SQL_KEYWORDS.has(col.toUpperCase()) && /^[a-zA-Z_][a-zA-Z0-9_]*$/.test(col)) {
        const dir = toks[1] && toks[1].toUpperCase() === "DESC" ? " DESC" : "";
        sortCols.push(`${col}${dir}`);
      }
    }
  }

  const esrIndexCols = [...equalityCols];
  const seenBase = new Set(equalityCols.map((c) => c.toLowerCase()));
  for (const sc of sortCols) {
    const base = sc.split(/\s+/)[0].toLowerCase();
    if (!seenBase.has(base)) {
      esrIndexCols.push(sc);
      seenBase.add(base);
    }
  }
  for (const rc of rangeCols) {
    if (!seenBase.has(rc.toLowerCase())) {
      esrIndexCols.push(rc);
      seenBase.add(rc.toLowerCase());
    }
  }

  const plan = String(explainText || "").trim();
  if (plan) {
    if (/\bSeq Scan\b/i.test(plan)) {
      findings.push({
        severity: "HIGH",
        code: "EXPLAIN_SEQ_SCAN",
        detail: "EXPLAIN plan performs a full-table Seq Scan.",
        remediation: "Apply the ESR composite B-Tree index below.",
      });
    }
    if (/external merge\s+Disk/i.test(plan)) {
      findings.push({
        severity: "HIGH",
        code: "EXPLAIN_DISK_SORT_SPILL",
        detail: "Sort spilled to disk (work_mem exceeded).",
        remediation: "Include ORDER BY columns in your composite index.",
      });
    }
    if (/\bSCAN (?:TABLE )?[a-zA-Z0-9_]+/.test(plan) && !/USING INDEX/i.test(plan)) {
      findings.push({
        severity: "HIGH",
        code: "SQLITE_FULL_SCAN",
        detail: "SQLite EXPLAIN QUERY PLAN executes a full table SCAN.",
        remediation: "Create the ESR composite index below.",
      });
    }
  }

  const recommendedDdl = buildEsrIndexDdl(dialect, tableName, esrIndexCols);
  const penalty = findings.reduce(
    (acc, f) => acc + (f.severity === "CRITICAL" ? 35 : f.severity === "HIGH" ? 16 : f.severity === "WARN" ? 6 : 2),
    0
  );
  const performanceScore = Math.max(0, Math.min(100, 100 - penalty));

  const markdownReport = [
    `# SqlExplain & ESR Index Advisor — Score: ${performanceScore}/100 (${dialect})`,
    "",
    `- **Target Table**: \`${tableName}\``,
    `- **ESR Column Order**: Equality \`[${equalityCols.join(", ")}]\` → Sort \`[${sortCols.join(", ")}]\` → Range \`[${rangeCols.join(", ")}]\``,
    "",
    "## Recommended Zero-Downtime Index DDL",
    "```sql",
    recommendedDdl,
    "```",
    "",
    "## Anti-Pattern & Plan Findings",
    ...(findings.length
      ? findings.map((f) => `- **[${f.severity}] \`${f.code}\`**: ${f.detail} *Fix*: ${f.remediation}`)
      : ["- Clean query structure — no major anti-patterns detected."]),
  ].join("\n");

  return {
    dialect,
    tableName,
    equalityCols,
    sortCols,
    rangeCols,
    esrIndexCols,
    recommendedDdl,
    performanceScore,
    findings,
    markdownReport,
  };
}
