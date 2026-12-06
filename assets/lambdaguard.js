import { validateLicenseKeyFormat } from "./checkout.js";

export function isLambdaGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-FN-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const STATIC_TMP_OR_GLOBAL_TENANT_RE = /(?:writeFileSync\s*\(\s*["'`]\/tmp\/[a-zA-Z0-9_.-]+["'`]|open\s*\(\s*["']\/tmp\/[a-zA-Z0-9_.-]+["']|\blet\s+currentTenant\w*\s*=)/i;
const EVENT_SHELL_INJECTION_RE = /(?:execSync\s*\(\s*`[^`]*\$\{(?:s3Key|event|record)|subprocess\.(?:run|Popen)\s*\([^)]*shell\s*=\s*True)/i;
const IAM_WILDCARD_ROLE_RE = /Action\s*:\s*["']\*["'][\s\S]{0,120}?Resource\s*:\s*["']\*["']/i;
const HIGH_TIMEOUT_NO_CONCURRENCY_RE = /\btimeout\s*:\s*(?:[3-8]\d\d|900)\b/i;
const RESERVED_CONCURRENCY_RE = /(?:ReservedConcurrentExecutions|reservedConcurrency)\s*:/i;

export function buildHardenedLambdaBlueprintBrowser() {
  return `# Hardened AWS SAM / Serverless YAML (Scoped IAM + ReservedConcurrency + DLQ)
Resources:
  InvoiceWorkerFunction:
    Type: AWS::Serverless::Function
    Properties:
      Timeout: 30
      ReservedConcurrentExecutions: 25
      DeadLetterQueue:
        Type: SQS
        TargetArn: !GetAtt WorkerDlq.Arn
      Policies:
        - S3ReadPolicy:
            BucketName: acme-invoices-prod

// Hardened handler.ts: ephemeral mkdtempSync + execFileSync argv array + zero global tenant state
export const handler = async (event: S3Event) => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "job-"));
  try {
    const safeKey = path.basename(decodeURIComponent(event.Records[0].s3.object.key));
    execFileSync("ffmpeg", ["-i", path.join(workDir, safeKey), path.join(workDir, "out.mp4")], { timeout: 15000 });
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
};`;
}

export function auditLambdaCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (EVENT_SHELL_INJECTION_RE.test(active)) {
    findings.push({
      ruleId: "FN_SERVERLESS_EVENT_COMMAND_INJECTION",
      severity: "critical",
      title: "S3 / SQS / EventBridge payload interpolated into shell `execSync()` or `subprocess(..., shell=True)`!",
      remediation: "Sanitize S3 object keys and invoke binaries via `execFileSync(cmd, [arg1, arg2])` without a shell.",
    });
  }

  if (STATIC_TMP_OR_GLOBAL_TENANT_RE.test(active)) {
    findings.push({
      ruleId: "FN_WARM_CONTAINER_TMP_OR_GLOBAL_TENANT_LEAK",
      severity: "critical",
      title: "Static `/tmp/...` filename or mutable module-scope tenant variable leaks data across warm Lambda invocations!",
      remediation: "Use per-invocation `fs.mkdtempSync()` cleaned up in `finally {}` and pass tenant context strictly as function arguments.",
    });
  }

  if (IAM_WILDCARD_ROLE_RE.test(active)) {
    findings.push({
      ruleId: "FN_IAM_EXECUTION_ROLE_WILDCARD_ADMIN",
      severity: "high",
      title: "Serverless execution role grants `Action: \"*\"` on `Resource: \"*\"` enabling full cloud account takeover on RCE!",
      remediation: "Assign dedicated least-privilege IAM roles per function scoped to exact bucket/table ARNs.",
    });
  }

  if (HIGH_TIMEOUT_NO_CONCURRENCY_RE.test(active) && !RESERVED_CONCURRENCY_RE.test(active)) {
    findings.push({
      ruleId: "FN_DENIAL_OF_WALLET_UNBOUNDED_CONCURRENCY_TIMEOUT",
      severity: "medium",
      title: "300s-900s function `timeout` configured without `ReservedConcurrentExecutions` cap (Denial-of-Wallet bill-shock risk)!",
      remediation: "Set explicit `ReservedConcurrentExecutions`, tighten `Timeout <= 30s`, and attach an SQS `DeadLetterQueue`.",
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
    hardenedLambda: buildHardenedLambdaBlueprintBrowser(),
  };
}
