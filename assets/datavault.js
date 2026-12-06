/**
 * DataVault & CSV-to-SQLite Studio — Client-Side Engine (Web App #18)
 * Pure-JS RFC-4180 CSV Parser, Column Type Inference, PII Masker & Multi-Dialect SQL Builder
 */

import { validateLicenseKeyFormat } from "./checkout.js";

const INT_RE = /^[+-]?\d+$/;
const FLOAT_RE = /^[+-]?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?$/;
const EMAIL_RE = /\b([A-Za-z0-9])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;
const SECRET_RE = /\b(sk-(?:proj-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,})\b/g;

export function sanitizeSqlIdentifier(raw, fallback = "col") {
  let cleaned = String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, "_")
    .replace(/^_+|_+$/g, "");
  if (!cleaned) cleaned = fallback;
  if (/^\d/.test(cleaned)) cleaned = `c_${cleaned}`;
  return cleaned;
}

export function parseCsvMatrix(csvText = "") {
  const src = String(csvText || "").replace(/^\uFEFF/, "");
  const rows = [];
  let row = [];
  let cell = "";
  let inQuotes = false;

  for (let i = 0; i < src.length; i += 1) {
    const ch = src[i];
    if (inQuotes) {
      if (ch === '"' && src[i + 1] === '"') {
        cell += '"';
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cell += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(cell);
      cell = "";
    } else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && src[i + 1] === "\n") i += 1;
      row.push(cell);
      if (row.some((c) => c.trim() !== "")) rows.push(row);
      row = [];
      cell = "";
    } else {
      cell += ch;
    }
  }
  if (cell.length > 0 || row.length > 0) {
    row.push(cell);
    if (row.some((c) => c.trim() !== "")) rows.push(row);
  }
  if (rows.length === 0) throw new Error("CSV input is empty.");
  return { headers: rows[0], rows: rows.slice(1) };
}

export function maskPiiCell(value = "") {
  return String(value || "")
    .replace(EMAIL_RE, "$1***@$2")
    .replace(SECRET_RE, "[REDACTED_SECRET]");
}

export function isDataVaultPro(licenseKey = "") {
  const upper = String(licenseKey || "").trim().toUpperCase();
  return (
    validateLicenseKeyFormat(upper) &&
    (upper.startsWith("FS-PRO-DV-") || upper.startsWith("FS-PRO-BUNDLE-"))
  );
}

export function convertCsvToTypedSql(
  csvText,
  { tableName = "imported_data", dialect = "sqlite", redactPii = false, licenseKey = "" } = {}
) {
  const { headers, rows } = parseCsvMatrix(csvText);
  const pro = isDataVaultPro(licenseKey);
  const cap = pro ? 10000 : 100;
  const sliced = rows.slice(0, cap).map((r) => (redactPii ? r.map((c) => maskPiiCell(c)) : r));

  const seen = new Map();
  const columns = headers.map((h, idx) => {
    const base = sanitizeSqlIdentifier(h, `col_${idx + 1}`);
    const count = (seen.get(base) || 0) + 1;
    seen.set(base, count);
    const name = count > 1 ? `${base}_${count}` : base;

    const vals = sliced.map((r) => (r[idx] ?? "").trim()).filter((v) => v !== "");
    let sqlType = "TEXT";
    if (vals.length > 0 && vals.every((v) => INT_RE.test(v))) sqlType = "INTEGER";
    else if (vals.length > 0 && vals.every((v) => INT_RE.test(v) || FLOAT_RE.test(v))) sqlType = "REAL";

    return {
      original: h,
      name,
      sqlType,
      nullCount: sliced.length - vals.length,
      distinctCount: new Set(vals).size,
    };
  });

  const dl = String(dialect || "sqlite").toLowerCase();
  const typeMap =
    dl === "postgres"
      ? { INTEGER: "BIGINT", REAL: "DOUBLE PRECISION", TEXT: "TEXT" }
      : dl === "mysql"
      ? { INTEGER: "BIGINT", REAL: "DOUBLE", TEXT: "TEXT" }
      : { INTEGER: "INTEGER", REAL: "REAL", TEXT: "TEXT" };

  const tbl = sanitizeSqlIdentifier(tableName, "imported_data");
  const colDefs = columns.map((c) => `  "${c.name}" ${typeMap[c.sqlType]}`).join(",\n");
  const createSql = `CREATE TABLE IF NOT EXISTS "${tbl}" (\n${colDefs}\n);`;

  const colList = columns.map((c) => `"${c.name}"`).join(", ");
  const inserts = sliced.map((r) => {
    const vals = columns.map((c, idx) => {
      const v = (r[idx] ?? "").trim();
      if (v === "") return "NULL";
      if (c.sqlType === "INTEGER" || c.sqlType === "REAL") return v;
      return `'${v.replace(/'/g, "''")}'`;
    });
    return `INSERT INTO "${tbl}" (${colList}) VALUES (${vals.join(", ")});`;
  });

  return {
    isPro: pro,
    tableName: tbl,
    dialect: dl,
    columns,
    totalRows: rows.length,
    exportedRows: sliced.length,
    truncated: rows.length > cap,
    sql: `${createSql}${inserts.length ? "\n\n" + inserts.join("\n") : ""}\n`,
  };
}
