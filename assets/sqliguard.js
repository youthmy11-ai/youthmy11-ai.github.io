import { validateLicenseKeyFormat } from "./checkout.js";

export function isSqliGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-SQ-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const RAW_QUERY_SQLI_RE = /(?:\$queryRawUnsafe|\$executeRawUnsafe|\bknex\.raw|\bsqlalchemy\.text|\bRawSQL|\bcursor\.execute|\bdb\.query)\s*\(\s*(?:`[^`]*\$\{|f"[^"]*\{|f'[^']*\{|["'][^"']*["']\s*\+)/i;
const DYNAMIC_ORDER_BY_RE = /\bORDER\s+BY\s+(?:\$\{(?!orderSql\b)[^}]+\}|\{(?!order_sql\b)[a-zA-Z0-9_.]+\}|["']\s*\+)/i;
const UNESCAPED_LIKE_WILDCARD_RE = /\bI?LIKE\s+['"`]?%(?:\$\{(?!safePattern\b)|\{[a-zA-Z0-9_.]+\})/i;
const SUPERUSER_DB_URI_RE = /(?:postgres(?:ql)?:\/\/postgres:|mysql:\/\/root:|GRANT\s+ALL\s+PRIVILEGES)/i;

export function buildHardenedSqliBlueprintBrowser() {
  return `// Hardened Tagged-Template Parameterized Query, Allowlisted Sort Map & Escaped LIKE Pattern
import { Prisma } from "@prisma/client";

const SORT_COLUMN_MAP: Record<string, Prisma.Sql> = {
  created_at: Prisma.sql\`"created_at" DESC\`,
  amount_cents: Prisma.sql\`"amount_cents" DESC\`,
};

export function escapeLikeWildcards(raw: string): string {
  return raw.slice(0, 64).replace(/[\\\\%_]/g, (m) => \`\\\\\${m}\`);
}

// Connect via least-privilege app_rw role (never postgres superuser)
export async function searchTenantInvoices(prisma: any, tenantId: string, q: string, sortKey: string) {
  const orderSql = SORT_COLUMN_MAP[sortKey] ?? SORT_COLUMN_MAP.created_at;
  const safePattern = \`%\${escapeLikeWildcards(q)}%\`;
  return prisma.$queryRaw\`
    SELECT id, number, amount_cents, created_at
    FROM invoices
    WHERE tenant_id = \${tenantId} AND title ILIKE \${safePattern} ESCAPE '\\'
    ORDER BY \${orderSql}
    LIMIT 50
  \`;
}`;
}

export function auditSqliCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (RAW_QUERY_SQLI_RE.test(active)) {
    findings.push({
      ruleId: "SQ_RAW_QUERY_STRING_INTERPOLATION_SQLI",
      severity: "critical",
      title: "Interpolated string passed into `$queryRawUnsafe` / `knex.raw` / `sqlalchemy.text` / `cursor.execute` — full UNION / stacked-query SQL Injection!",
      remediation: "Use tagged template parameterization (`prisma.$queryRaw`...``) or `$1` / `:param` bind variables.",
    });
  }

  if (DYNAMIC_ORDER_BY_RE.test(active)) {
    findings.push({
      ruleId: "SQ_DYNAMIC_ORDER_BY_OR_IDENTIFIER_INJECTION",
      severity: "critical",
      title: "Unvalidated request expression interpolated into `ORDER BY` — enables boolean-blind `(CASE WHEN ...)` SQL extraction!",
      remediation: "Map user sort keys against a strict static allowlist dictionary (`SORT_COLUMN_MAP[sortKey]`).",
    });
  }

  if (UNESCAPED_LIKE_WILDCARD_RE.test(active) && !active.includes("escapeLike")) {
    findings.push({
      ruleId: "SQ_LIKE_WILDCARD_DOS_UNESCAPED_PERCENT",
      severity: "high",
      title: "Unescaped `%` / `_` metacharacters inside `LIKE` / `ILIKE` pattern — `%%%%%` payloads trigger pathological CPU scans & boolean probing!",
      remediation: "Escape `\\`, `%`, and `_` before wrapping search terms and specify `ESCAPE '\\\\'`.",
    });
  }

  if (SUPERUSER_DB_URI_RE.test(active)) {
    findings.push({
      ruleId: "SQ_SUPERUSER_DB_ROLE_IN_APP_RUNTIME",
      severity: "high",
      title: "Application connects with `postgres://postgres:` or `mysql://root:` superuser role — turns any SQLi into `COPY TO PROGRAM` OS RCE & RLS bypass!",
      remediation: "Connect application workers using a least-privilege `NOBYPASSRLS` role (`app_rw`).",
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
    hardenedSqli: buildHardenedSqliBlueprintBrowser(),
  };
}
