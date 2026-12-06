import { validateLicenseKeyFormat } from "./checkout.js";

export function isAbacGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-AB-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const SINGLE_ID_MISSING_TENANT_RE = /\b(?:findUnique|findById|findByIdAndDelete|findByIdAndUpdate|delete)\s*\(\s*(?:\{\s*where\s*:\s*\{\s*id\s*:|req\.(?:params|query)\.id)/i;
const TENANT_SCOPE_KEY_RE = /\b(?:tenantId|tenant_id|orgId|org_id|organizationId|organization_id|workspaceId|ownerId)\s*:/i;
const UNTRUSTED_TENANT_SOURCE_RE = /(?:req\.headers\[\s*["']x-(?:tenant|org|workspace)-id["']\s*\]|req\.(?:body|query)\.(?:tenantId|orgId|organizationId|workspaceId))/i;
const CLIENT_ROLE_SPOOF_RE = /(?:req\.(?:body|query)\.(?:role|isAdmin|is_admin|permissions)|req\.headers\[\s*["']x-(?:user-role|is-admin)["']\s*\])/i;
const SEQUENTIAL_PUBLIC_ID_RE = /(?:@default\s*\(\s*autoincrement\s*\(\s*\)\s*\)|\bSERIAL\s+PRIMARY\s+KEY\b|Number\s*\(\s*req\.params\.id\s*\))/i;

export function buildHardenedAbacBlueprintBrowser() {
  return `// Hardened Session-Derived Composite Tenant-Scoped Query, Server RBAC Policy & UUIDv7 Public IDs
// schema.prisma: id String @id @default(uuid(7))
app.delete("/api/invoices/:invoiceUuid", requireVerifiedSession, async (req, res) => {
  const { orgId, permissions } = req.session.user;
  if (!permissions.includes("billing:invoice:delete")) {
    return res.status(403).json({ error: "Forbidden" });
  }
  const deleted = await prisma.invoice.deleteMany({
    where: {
      id: String(req.params.invoiceUuid),
      organizationId: orgId,
    },
  });
  if (deleted.count === 0) return res.status(404).json({ error: "Not found" });
  return res.json({ deleted: true });
});`;
}

export function auditAbacCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .join("\n");

  const findings = [];

  if (SINGLE_ID_MISSING_TENANT_RE.test(active) && !TENANT_SCOPE_KEY_RE.test(active)) {
    findings.push({
      ruleId: "AB_SINGLE_ID_LOOKUP_MISSING_TENANT_SCOPE_IDOR",
      severity: "critical",
      title: "Record fetched/mutated solely by `req.params.id` without composite `organizationId` / `tenantId` predicate — OWASP API1 BOLA / IDOR!",
      remediation: "Scope every read, update, and delete with both resource ID and session-verified `organizationId` (`deleteMany({ where: { id, organizationId: session.orgId } })`).",
    });
  }

  if (UNTRUSTED_TENANT_SOURCE_RE.test(active)) {
    findings.push({
      ruleId: "AB_UNTRUSTED_HEADER_OR_BODY_TENANT_ID_SPOOF",
      severity: "critical",
      title: "Tenant identifier read from `x-tenant-id` header or `req.body.orgId` — cross-tenant horizontal privilege escalation!",
      remediation: "Derive `orgId` / `tenantId` exclusively from the cryptographically verified server session or verified membership table.",
    });
  }

  if (CLIENT_ROLE_SPOOF_RE.test(active)) {
    findings.push({
      ruleId: "AB_CLIENT_ROLE_OR_ISADMIN_TRUSTED_FROM_REQUEST",
      severity: "critical",
      title: "Authorization checks `req.body.role` / `req.body.isAdmin` / `x-is-admin` header — instant vertical admin escalation!",
      remediation: "Evaluate permissions strictly from server-side session claims (`req.session.user.permissions`) or database RBAC/ABAC policies.",
    });
  }

  if (SEQUENTIAL_PUBLIC_ID_RE.test(active)) {
    findings.push({
      ruleId: "AB_SEQUENTIAL_AUTOINCREMENT_PUBLIC_ID_ENUMERATION",
      severity: "high",
      title: "Sequential `autoincrement()` / `Number(req.params.id)` exposed on REST routes — amplifies BOLA scraping & competitor volume leaks!",
      remediation: "Expose unguessable `UUIDv7` / `ULID` public identifiers on external API routes.",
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
    hardenedAbac: buildHardenedAbacBlueprintBrowser(),
  };
}
