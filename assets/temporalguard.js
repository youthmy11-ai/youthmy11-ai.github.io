import { validateLicenseKeyFormat } from "./checkout.js";

export function isTemporalGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-TM-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const NONDETERMINISTIC_CALL_RE = /(?:Math\.random\s*\(|Date\.now\s*\(|crypto\.randomUUID\s*\(|\bfetch\s*\(|fs\.readFile)/i;
const PROXY_ACTIVITIES_RE = /proxyActivities\s*(?:<[^>]*>)?\s*\(/i;
const BOUNDED_RETRY_RE = /maximumAttempts\s*:\s*[1-9]/i;
const SENSITIVE_WORKFLOW_ARG_RE = /workflow[A-Za-z0-9_]*\s*\([^)]*\b(?:ssn|apiKey|password|creditCard|secretKey)\b/i;
const PAYLOAD_CODEC_RE = /payloadCodecs|PayloadCodec/i;
const UNBOUNDED_WHILE_TRUE_RE = /while\s*\(\s*true\s*\)|while\s+True\s*:/;
const CONTINUE_AS_NEW_RE = /continueAsNew|continue_as_new/i;

export function buildHardenedTemporalBlueprintBrowser() {
  return `// Hardened Temporal.io Workflow: Deterministic uuid4/sleep + Bounded Retry + PayloadCodec + continueAsNew
import { proxyActivities, uuid4, sleep, continueAsNew, workflowInfo } from "@temporalio/workflow";

const { chargeStripe } = proxyActivities({
  startToCloseTimeout: "30s",
  retry: { maximumAttempts: 4, nonRetryableErrorTypes: ["CardDeclinedError"] },
});

// Worker configured with AES-256-GCM PayloadCodec (dataConverter: { payloadCodecs: [aesGcmCodec] })
export async function billingSubscriptionWorkflow(customerRefId: string) {
  while (!workflowInfo().isContinueAsNewSuggested) {
    const idempotencyKey = uuid4();
    await chargeStripe({ customerRefId, idempotencyKey });
    await sleep("30 days");
  }
  await continueAsNew<typeof billingSubscriptionWorkflow>(customerRefId);
}`;
}

export function auditTemporalCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("//") && !ln.trim().startsWith("#"))
    .join("\n");

  const findings = [];

  if (NONDETERMINISTIC_CALL_RE.test(active)) {
    findings.push({
      ruleId: "TM_NONDETERMINISTIC_SIDE_EFFECT_IN_WORKFLOW",
      severity: "critical",
      title: "Workflow calls non-deterministic `Math.random()`, `Date.now()`, `randomUUID()`, or `fetch()` breaking replay!",
      remediation: "Use `@temporalio/workflow` deterministic primitives (`uuid4()`, `sleep()`) and move all I/O into Activities.",
    });
  }

  if (PROXY_ACTIVITIES_RE.test(active) && !BOUNDED_RETRY_RE.test(active)) {
    findings.push({
      ruleId: "TM_UNBOUNDED_ACTIVITY_RETRY_DENIAL_OF_WALLET",
      severity: "critical",
      title: "`proxyActivities` omits `retry.maximumAttempts`, causing infinite Stripe/LLM retry loops by default!",
      remediation: "Set explicit `retry: { maximumAttempts: 4, nonRetryableErrorTypes: [...] }` on billing and LLM activities.",
    });
  }

  if (SENSITIVE_WORKFLOW_ARG_RE.test(active) && !PAYLOAD_CODEC_RE.test(raw)) {
    findings.push({
      ruleId: "TM_PLAINTEXT_SECRET_OR_PII_IN_EVENT_HISTORY",
      severity: "high",
      title: "Workflow accepts raw `apiKey`/`password`/`ssn` persisted in Temporal Event History without `PayloadCodec`!",
      remediation: "Pass opaque reference IDs into workflows and configure an AES-256-GCM `PayloadCodec` on workers.",
    });
  }

  if (UNBOUNDED_WHILE_TRUE_RE.test(active) && !CONTINUE_AS_NEW_RE.test(active)) {
    findings.push({
      ruleId: "TM_ETERNAL_WORKFLOW_MISSING_CONTINUE_AS_NEW",
      severity: "medium",
      title: "Eternal `while (true)` workflow loop lacks `continueAsNew`, risking 51,200-event history termination!",
      remediation: "Check `workflowInfo().isContinueAsNewSuggested` and rotate execution history via `continueAsNew`.",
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
    hardenedTemporal: buildHardenedTemporalBlueprintBrowser(),
  };
}
