import { validateLicenseKeyFormat } from "./checkout.js";

export function isBflaGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-BF-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const ADMIN_ROUTE_RE = /\b(?:app|router)\.(?:get|post|put|patch|delete)\s*\(\s*['"`]\/(?:api\/)?(?:admin|internal|backoffice|superuser)\b[^)]*,\s*(?:async\s*)?\(\s*req\b/i;
const METHOD_OVERRIDE_RE = /(?:\bmethodOverride\s*\(|x-http-method-override|x-method-override|\b_method\b)/i;
const PUBLIC_DEBUG_ACTUATOR_RE = /['"`]\/(?:actuator\/(?:env|heapdump|mappings|beans)|debug\/pprof|_debug|__nextjs_original-stack-frame)\b/i;
const UNGUARDED_DELETE_RE = /\b(?:app|router)\.delete\s*\(\s*['"`][^'"`]+['"`]\s*,\s*(?:async\s*)?\(\s*req\b/i;

export function buildHardenedBflaBlueprintBrowser() {
  return `// Hardened Default-Deny RBAC Router + Explicit Admin Capability Check + Isolated Internal Metrics Port
import express from "express";

export function requireCapability(requiredScope) {
  return (req, res, next) => {
    const scopes = Array.isArray(req.session?.scopes) ? req.session.scopes : [];
    if (!req.session?.userId || !scopes.includes(requiredScope)) {
      return res.status(403).json({ error: "FORBIDDEN_FUNCTION_LEVEL_ACCESS" });
    }
    return next();
  };
}

export const adminRouter = express.Router();
adminRouter.use(requireCapability("billing:refund:admin"));

adminRouter.post("/billing/refund", async (req, res) => {
  return res.json({ refunded: true, actorId: req.session.userId });
});

export function registerWorkspaceDeleteRoute(app, prisma) {
  app.delete("/api/workspaces/:id", requireCapability("workspace:delete:owner"), async (req, res) => {
    await prisma.workspace.deleteMany({ where: { id: req.params.id, ownerId: req.session.userId } });
    return res.status(204).end();
  });
}`;
}

export function auditBflaCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (ADMIN_ROUTE_RE.test(active) && !active.includes("requireAdmin") && !active.includes("requireRole") && !active.includes("requireCapability")) {
    findings.push({
      ruleId: "BF_ADMIN_ROUTE_MISSING_ROLE_GUARD",
      severity: "critical",
      title: "`/api/admin/*` or `/internal/*` route handler registered directly with `(req, res)` and zero RBAC/capability middleware (OWASP API5:2023 BFLA)!",
      remediation: "Mount admin routes on a dedicated router guarded by `router.use(requireCapability('admin:...'))` with default-deny enforcement.",
    });
  }

  if (METHOD_OVERRIDE_RE.test(active)) {
    findings.push({
      ruleId: "BF_HTTP_METHOD_OVERRIDE_MIDDLEWARE_BYPASS",
      severity: "high",
      title: "`X-HTTP-Method-Override` / `methodOverride()` enabled — smuggles `DELETE` / `PUT` admin mutations inside `POST` requests past WAF & gateway ACLs!",
      remediation: "Disable `methodOverride` on JSON APIs and enforce exact HTTP verb + capability checks inside the application router.",
    });
  }

  if (PUBLIC_DEBUG_ACTUATOR_RE.test(active)) {
    findings.push({
      ruleId: "BF_EXPOSED_ACTUATOR_OR_DEBUG_ENDPOINT",
      severity: "critical",
      title: "`/actuator/heapdump`, `/actuator/env`, or `/debug/pprof` mounted on public HTTP router — dumps live memory secrets & JVM/Go credentials!",
      remediation: "Disable heapdump/env actuators in production and bind `/metrics` exclusively to an internal cluster-only management port.",
    });
  }

  if (UNGUARDED_DELETE_RE.test(active) && !active.includes("requireCapability") && !active.includes("requireAuth") && !active.includes("requireRole")) {
    findings.push({
      ruleId: "BF_DESTRUCTIVE_DELETE_MISSING_AUTH_MIDDLEWARE",
      severity: "high",
      title: "Destructive `.delete('/api/...')` endpoint registered without an explicit auth/owner capability middleware in the route chain!",
      remediation: "Attach `requireCapability('resource:delete:owner')` and scope the ORM delete to `ownerId: req.session.userId`.",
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
    hardenedBfla: buildHardenedBflaBlueprintBrowser(),
  };
}
