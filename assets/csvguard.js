import { validateLicenseKeyFormat } from "./checkout.js";

export function isCsvGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-CV-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const CSV_EXPORT_SINK_RE = /(?:text\/csv|\bcsv\.(?:writer|DictWriter)\s*\(|\.to_csv\s*\(|\bjson2csv\b|\.join\s*\(\s*["'],["']\s*\)|`[^`]*\$\{[^}]+\},[^`]*\$\{)/i;
const FORMULA_GUARD_RE = /(?:sanitize_csv_cell|sanitizeCsvCell|escapeFormulae|FORMULA_DANGEROUS_PREFIXES|startswith\s*\(\s*\(\s*["']=["'])/i;
const NAIVE_CSV_CONCAT_RE = /(?:\.join\s*\(\s*["'],["']\s*\)|`[^`]*\$\{[^}]+\},[^`]*\$\{[^}]+\}`|f"[^"]*\{[^}]+\},\{[^}]+\}")/;
const UNBOUNDED_EXPORT_QUERY_RE = /(?:\.findMany\s*\(\s*\)|SELECT\s+\*\s+FROM\s+\w+(?![\s\S]*\bLIMIT\b)|\.fetchall\s*\(\s*\))/i;
const SECRET_COLUMN_EXPORT_RE = /\b(?:password_hash|hashed_password|totp_secret|mfa_secret|refresh_token|stripe_secret|ssn)\b/i;

export function buildHardenedCsvBlueprintBrowser() {
  return `// Hardened RFC-4180 Streaming CSV Exporter with Formula-Prefix Neutralization & Explicit Column Projection
import csv
import io

FORMULA_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\\t", "\\r")

def sanitize_csv_cell(val: object) -> str:
    text = "" if val is None else str(val)
    return f"'{text}" if text.startswith(FORMULA_DANGEROUS_PREFIXES) else text

def stream_customer_billing_csv(cursor):
    buf = io.StringIO()
    writer = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\\r\\n")
    writer.writerow(["id", "display_name", "email", "plan_tier"])
    cursor.execute("SELECT id, display_name, email, plan_tier FROM customers ORDER BY id LIMIT 50000")
    while batch := cursor.fetchmany(500):
        for row in batch:
            writer.writerow([sanitize_csv_cell(col) for col in row])
    return buf.getvalue()`;
}

export function auditCsvCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (CSV_EXPORT_SINK_RE.test(active) && !FORMULA_GUARD_RE.test(active)) {
    findings.push({
      ruleId: "CV_EXCEL_DDE_FORMULA_INJECTION_UNESCAPED",
      severity: "critical",
      title: "CSV/Spreadsheet export omits `=`, `+`, `-`, `@`, `\\t`, `\\r` prefix neutralization — `=CMD|' /C calc'!A0` DDE RCE & Google Sheets `IMPORTXML` exfiltration!",
      remediation: "Prefix cells starting with `=`, `+`, `-`, `@`, `\\t`, or `\\r` with a leading single quote (`'`) before writing CSV rows.",
    });
  }

  if (NAIVE_CSV_CONCAT_RE.test(active)) {
    findings.push({
      ruleId: "CV_NAIVE_STRING_JOIN_BROKEN_RFC4180_QUOTING",
      severity: "high",
      title: "CSV rows built via raw string interpolation / `.join(',')` instead of an RFC-4180 `QUOTE_ALL` serializer — embedded commas & newlines corrupt columns!",
      remediation: "Use `csv.writer(..., quoting=csv.QUOTE_ALL)` or an RFC-4180 serializer that escapes double quotes (`\"\"`) and CRLF breaks.",
    });
  }

  if (UNBOUNDED_EXPORT_QUERY_RE.test(active) && !active.includes("fetchmany") && !active.toLowerCase().includes("cursor")) {
    findings.push({
      ruleId: "CV_UNBOUNDED_IN_MEMORY_EXPORT_OOM",
      severity: "high",
      title: "Unbounded `findMany()` / `fetchall()` / `SELECT *` materialized in RAM for CSV export — 1-click admin export triggers worker OOM crash!",
      remediation: "Stream rows in bounded batches (`cursor.fetchmany(500)` or keyset pagination) with a hard row `LIMIT`.",
    });
  }

  if (SECRET_COLUMN_EXPORT_RE.test(active)) {
    findings.push({
      ruleId: "CV_SENSITIVE_HASH_OR_SECRET_COLUMN_EXPORTED",
      severity: "critical",
      title: "Sensitive credential/PII column (`password_hash` / `totp_secret` / `refresh_token` / `ssn`) included in CSV export!",
      remediation: "Project an explicit allowlist of non-sensitive business columns (`id, display_name, email, plan_tier`).",
    });
  }

  const weights = { critical: 35, high: 18, medium: 10 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    findings,
    hardenedCsv: buildHardenedCsvBlueprintBrowser(),
  };
}
