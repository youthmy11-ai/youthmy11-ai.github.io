import { validateLicenseKeyFormat } from "./checkout.js";

export function isTrpcGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-TR-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const PUBLIC_MUTATION_RE = /publicProcedure[\s\S]{0,160}?\.mutation\s*\(/i;
const WEAK_ZOD_ANY_RE = /\.input\s*\(\s*z\.(?:any|unknown)\s*\(\s*\)/i;
const TRPC_HANDLER_RE = /(?:fetchRequestHandler|createNextApiHandler|createHTTPHandler)\s*\(/i;
const BATCHING_GUARD_RE = /(?:batching\s*:\s*\{\s*enabled\s*:\s*false|maxBatchSize)/i;
const ERROR_STACK_FORMATTER_RE = /errorFormatter[\s\S]{0,160}?error\.stack/i;

export function buildHardenedTrpcBlueprintBrowser() {
  return `// Hardened tRPC v11 Router: protectedProcedure + Strict Zod + Capped Batching + Safe Formatter
const t = initTRPC.context<Context>().create({
  errorFormatter({ shape }) {
    return { message: shape.message, code: shape.code };
  },
});

export const billingRouter = t.router({
  issueRefund: protectedProcedure
    .input(z.object({ invoiceId: z.string().uuid(), cents: z.number().int().min(1).max(500000) }).strict())
    .mutation(async ({ ctx, input }) => {
      return ctx.db.refund.create({
        data: { invoiceId: input.invoiceId, cents: input.cents, actorId: ctx.session.user.id },
      });
    }),
});

export const POST = (req: Request) =>
  fetchRequestHandler({ endpoint: "/api/trpc", req, router: billingRouter, batching: { enabled: false } });`;
}

export function auditTrpcCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("//") && !ln.trim().startsWith("#"))
    .join("\n");

  const findings = [];

  if (PUBLIC_MUTATION_RE.test(active)) {
    findings.push({
      ruleId: "TR_PUBLIC_PROCEDURE_UNAUTHENTICATED_MUTATION",
      severity: "critical",
      title: "tRPC `publicProcedure` exposes state-mutating `.mutation()` without session/RBAC middleware!",
      remediation: "Switch state-changing mutations (except login/signup) to `protectedProcedure` enforcing `ctx.session.user`.",
    });
  }

  if (WEAK_ZOD_ANY_RE.test(active)) {
    findings.push({
      ruleId: "TR_UNVALIDATED_ZOD_ANY_INPUT_MASS_ASSIGNMENT",
      severity: "critical",
      title: "tRPC procedure accepts `z.any()` or `z.unknown()`, bypassing runtime validation & enabling mass assignment!",
      remediation: "Define explicit `z.object({...}).strict()` schemas with bounded string lengths and numeric ceilings.",
    });
  }

  if (TRPC_HANDLER_RE.test(active) && !BATCHING_GUARD_RE.test(active)) {
    findings.push({
      ruleId: "TR_UNBOUNDED_BATCH_REQUEST_AMPLIFICATION_DOS",
      severity: "high",
      title: "tRPC HTTP adapter leaves unbounded `?batch=1` batching enabled, allowing 1000x single-request DoS!",
      remediation: "Disable batching (`batching: { enabled: false }`) on public/auth endpoints or enforce `maxBatchSize <= 10`.",
    });
  }

  if (ERROR_STACK_FORMATTER_RE.test(active)) {
    findings.push({
      ruleId: "TR_ERROR_FORMATTER_LEAKS_SERVER_STACK_TRACE",
      severity: "medium",
      title: "`initTRPC` `errorFormatter` serializes raw `error.stack` into public JSON RPC error responses!",
      remediation: "Strip stack traces and internal database causes from `errorFormatter` responses in production.",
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
    hardenedTrpc: buildHardenedTrpcBlueprintBrowser(),
  };
}
