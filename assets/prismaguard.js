import { validateLicenseKeyFormat } from "./checkout.js";

export function isPrismaGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-PR-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const CASCADE_DELETE_RE = /onDelete\s*:\s*Cascade/i;
const FLOAT_MONEY_COLUMN_RE = /\b(?:amount|balance|price|total|fee|payout)\w*\s+Float\b/i;
const RELATION_FK_RE = /@relation\s*\(\s*fields\s*:\s*\[\s*([a-zA-Z0-9_]+)\s*\]/gi;
const INDEX_DECL_RE = /@@(?:index|unique)\s*\(\s*\[([^\]]+)\]/gi;
const ACCEPT_DATA_LOSS_CI_RE = /(?:--accept-data-loss|migrate\s+reset\s+--force)/i;

export function buildHardenedPrismaBlueprintBrowser() {
  return `// Hardened schema.prisma: Restrict Ledger Deletes + BigInt/Decimal Money + Indexed FK + migrate deploy
model Invoice {
  id          String   @id @default(uuid())
  userId      String
  amountCents BigInt
  user        User     @relation(fields: [userId], references: [id], onDelete: Restrict)

  @@index([userId])
}
// CI deploy: npx prisma migrate deploy`;
}

export function auditPrismaCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (ACCEPT_DATA_LOSS_CI_RE.test(raw)) {
    findings.push({
      ruleId: "PR_DB_PUSH_ACCEPT_DATA_LOSS_OR_FORCE_RESET_IN_CI",
      severity: "critical",
      title: "CI/CD pipeline invokes `prisma db push --accept-data-loss` or `migrate reset --force`, risking table drops!",
      remediation: "Use deterministic `npx prisma migrate deploy` exclusively in staging and production pipelines.",
    });
  }

  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("//"))
    .join("\n");

  if (CASCADE_DELETE_RE.test(active)) {
    findings.push({
      ruleId: "PR_UNSAFE_ONDELETE_CASCADE_LEDGER_WIPE",
      severity: "critical",
      title: "`onDelete: Cascade` silently wipes child invoices/orders/audit rows when a parent User or Tenant is deleted!",
      remediation: "Use `onDelete: Restrict` on financial/audit models and implement soft-deletion (`deletedAt`) on User/Tenant.",
    });
  }

  if (FLOAT_MONEY_COLUMN_RE.test(active)) {
    findings.push({
      ruleId: "PR_IEEE754_FLOAT_MONETARY_COLUMN_DRIFT",
      severity: "high",
      title: "Financial column (`amount`/`balance`/`price`/`payout`) uses IEEE-754 `Float`, causing cent-rounding drift!",
      remediation: "Store monetary amounts as integer minor units (`BigInt` / `Int` cents) or exact `@db.Decimal(19, 4)`.",
    });
  }

  const indexedCols = new Set();
  for (const m of active.matchAll(INDEX_DECL_RE)) {
    m[1].split(",").forEach((c) => indexedCols.add(c.trim()));
  }
  const fkCols = [...active.matchAll(RELATION_FK_RE)].map((m) => m[1]);
  if (fkCols.some((fk) => !indexedCols.has(fk))) {
    findings.push({
      ruleId: "PR_FOREIGN_KEY_MISSING_EXPLICIT_INDEX",
      severity: "medium",
      title: "`@relation` foreign-key column lacks `@@index([fk])`, causing PostgreSQL sequential-scan locks on JOINs!",
      remediation: "PostgreSQL does not auto-index foreign keys: add `@@index([userId])` on every `@relation` foreign-key field.",
    });
  }

  const weights = { critical: 35, high: 20, medium: 15 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    findings,
    hardenedPrisma: buildHardenedPrismaBlueprintBrowser(),
  };
}
