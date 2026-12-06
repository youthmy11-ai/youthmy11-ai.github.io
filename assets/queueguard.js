import { validateLicenseKeyFormat } from "./checkout.js";

export function isQueueGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-QG-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const LOCK_MS_RE = /(?:lockDuration|visibilityTimeout|visibility_timeout)\s*[:=]\s*(\d+)/i;
const P99_MS_RE = /(?:jobP99DurationMs|job_p99_ms|p99_ms)\s*[:=]\s*(\d+)/i;
const ACKS_EARLY_RE = /task_acks_late\s*[:=]\s*(?:false|False|0)\b/;
const REMOVE_ON_FAIL_TRUE_RE = /removeOnFail\s*[:=]\s*(?:true|True)\b/;
const ATTEMPTS_RE = /(?:attempts|max_retries|maxReceiveCount)\s*[:=]\s*(\d+)/i;
const BACKOFF_RE = /\b(?:exponential|retry_backoff)\b/i;

export function buildHardenedQueueConfigBrowser(jobP99Ms = 120000) {
  const p99 = Math.max(1000, Number(jobP99Ms) || 120000);
  const safeLock = Math.max(60000, p99 * 3);
  return `// Hardened BullMQ / Celery / SQS Worker Config (Zero Duplicate Execution + DLQ Safe)
export const hardenedWorkerConfig = {
  lockDuration: ${safeLock}, // >= 3x jobP99DurationMs (${p99}ms)
  jobP99DurationMs: ${p99},
  task_acks_late: true,
  task_reject_on_worker_lost: true,
  attempts: 5,
  backoff: { type: "exponential", delay: 2000 },
  removeOnComplete: { age: 3600, count: 2000 },
  removeOnFail: { age: 604800, count: 5000 },
};`;
}

export function auditQueueConfigBrowser(rawText) {
  const active = String(rawText || "")
    .split(/\r?\n/)
    .filter((ln) => {
      const s = ln.trim();
      return !s.startsWith("//") && !s.startsWith("#");
    })
    .map((ln) => ln.replace(/(?<!:)\/\/.*$/, ""))
    .join("\n");

  const findings = [];
  const mLock = LOCK_MS_RE.exec(active);
  const mP99 = P99_MS_RE.exec(active);
  const lockMs = mLock ? parseInt(mLock[1], 10) : 30000;
  const p99Ms = mP99 ? parseInt(mP99[1], 10) : 45000;

  if (lockMs < p99Ms * 2) {
    findings.push({
      ruleId: "QG_VISIBILITY_LOCK_SHORTER_THAN_JOB_P99",
      severity: "critical",
      title: `\`lockDuration\` / \`visibility_timeout\` (${lockMs}ms) < 2x job p99 (${p99Ms}ms) — triggers concurrent duplicate execution of the same job!`,
      remediation: `Set \`lockDuration\` >= 3x worst-case job runtime (${p99Ms * 3}ms) and make job handlers idempotent.`,
    });
  }

  if (ACKS_EARLY_RE.test(active)) {
    findings.push({
      ruleId: "QG_EARLY_ACK_SILENT_JOB_LOSS_ON_OOM",
      severity: "critical",
      title: "`task_acks_late: false` acknowledges tasks BEFORE execution — container SIGKILL/OOM permanently loses customer jobs!",
      remediation: "Enable `task_acks_late = True` and `task_reject_on_worker_lost = True`.",
    });
  }

  if (REMOVE_ON_FAIL_TRUE_RE.test(active)) {
    findings.push({
      ruleId: "QG_REMOVE_ON_FAIL_DELETES_DLQ_FORENSICS",
      severity: "high",
      title: "`removeOnFail: true` silently deletes failed jobs with zero Dead-Letter Queue (`DLQ`) forensic trail",
      remediation: "Retain bounded failed jobs (`removeOnFail: { age: 604800, count: 5000 }`) or route to a DLQ.",
    });
  }

  const mAtt = ATTEMPTS_RE.exec(active);
  const attempts = mAtt ? parseInt(mAtt[1], 10) : 3;
  if (attempts > 10 || (mAtt && !BACKOFF_RE.test(active))) {
    findings.push({
      ruleId: "QG_RETRY_STORM_WITHOUT_EXPONENTIAL_BACKOFF",
      severity: "high",
      title: `Retry policy (\`attempts=${attempts}\`) lacks bounded exponential backoff — poison-pill jobs hammer downstream APIs`,
      remediation: "Cap `attempts` at `5` with `{ type: 'exponential', delay: 2000 }` + jitter.",
    });
  }

  const weights = { critical: 36, high: 18, medium: 10 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";
  const recommendedLockMs = Math.max(60000, p99Ms * 3);

  return {
    score,
    grade,
    recommendedLockMs,
    findings,
    hardenedConfig: buildHardenedQueueConfigBrowser(p99Ms),
  };
}
