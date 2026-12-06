import { validateLicenseKeyFormat } from "./checkout.js";

export function isCostGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-CF-") || upper.startsWith("FS-PRO-BUNDLE-");
}

export function buildFinopsRemediationHclBrowser() {
  return `# CostGuard FinOps Remediation Baseline ($0 S3 Gateway VPC Endpoint + Budget Breaker)
resource "aws_vpc_endpoint" "s3_free_gateway" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.us-east-1.s3"
  vpc_endpoint_type = "Gateway" # $0/hr — eliminates $0.045/GB NAT S3 egress tax!
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/app/prod"
  retention_in_days = 30
}

resource "aws_budgets_budget" "monthly_guardrail" {
  name         = "monthly-bill-shock-guard"
  budget_type  = "COST"
  limit_amount = "500"
  limit_unit   = "USD"
  time_unit    = "MONTHLY"
}
`;
}

export function auditCloudFinopsBrowser(rawInput) {
  const text = String(rawInput || "");
  const cleaned = text.replace(/#[^\r\n]*/g, "");
  const findings = [];
  let monthlySavingsUsd = 0;

  const natMatches = [...cleaned.matchAll(/\bresource\s+"aws_nat_gateway"\s+"[^"]+"/g)];
  const hasS3Vpce = /\bresource\s+"aws_vpc_endpoint"\b[\s\S]*?\.s3"/.test(cleaned);
  if (natMatches.length > 0 && !hasS3Vpce) {
    const save = natMatches.length * 135;
    monthlySavingsUsd += save;
    findings.push({
      severity: "CRITICAL",
      code: "FINOPS_NAT_GATEWAY_WITHOUT_S3_VPCE",
      monthlySavingsUsd: save,
      detail: `${natMatches.length} NAT Gateway(s) provisioned without a $0 S3 Gateway VPC Endpoint ($0.045/GB tax)!`,
    });
  }

  const gp2Matches = [...cleaned.matchAll(/type\s*=\s*"gp2"/g)];
  if (gp2Matches.length > 0) {
    const save = gp2Matches.length * 16;
    monthlySavingsUsd += save;
    findings.push({
      severity: "MEDIUM",
      code: "FINOPS_LEGACY_GP2_EBS_VOLUME",
      monthlySavingsUsd: save,
      detail: `${gp2Matches.length} EBS volume(s) use legacy gp2 instead of gp3 (instant 20% storage cut).`,
    });
  }

  for (const m of cleaned.matchAll(/resource\s+"aws_cloudwatch_log_group"\s+"([^"]+)"\s*\{([^}]*)\}/g)) {
    if (!/retention_in_days/.test(m[2])) {
      monthlySavingsUsd += 45;
      findings.push({
        severity: "HIGH",
        code: "FINOPS_INFINITE_LOG_RETENTION",
        monthlySavingsUsd: 45,
        detail: `CloudWatch log group '${m[1]}' omits retention_in_days (never-expiring log storage).`,
      });
    }
  }

  for (const m of cleaned.matchAll(/resource\s+"aws_lambda_function"\s+"([^"]+)"\s*\{([^}]*)\}/g)) {
    if (!/reserved_concurrent_executions/.test(m[2])) {
      monthlySavingsUsd += 80;
      findings.push({
        severity: "HIGH",
        code: "FINOPS_UNCAPPED_LAMBDA_CONCURRENCY",
        monthlySavingsUsd: 80,
        detail: `Lambda '${m[1]}' lacks reserved_concurrent_executions (runaway recursive loop risk).`,
      });
    }
  }

  if (/instance_type\s*=\s*"(?:p4d|p5|g5|g6|a2-|Standard_NC)/.test(cleaned)) {
    monthlySavingsUsd += 420;
    findings.push({
      severity: "CRITICAL",
      code: "FINOPS_ON_DEMAND_GPU_24X7",
      monthlySavingsUsd: 420,
      detail: "On-Demand GPU instance running 24/7 without Spot or night/weekend stop schedule.",
    });
  }

  const penalty = findings.reduce(
    (acc, f) => acc + (f.severity === "CRITICAL" ? 30 : f.severity === "HIGH" ? 18 : 10),
    0
  );
  const finopsScore = Math.max(0, 100 - penalty);
  const grade =
    finopsScore >= 96 ? "A+" : finopsScore >= 88 ? "A" : finopsScore >= 75 ? "B" : finopsScore >= 60 ? "C" : finopsScore >= 40 ? "D" : "F";
  const annualSavingsUsd = Math.round(monthlySavingsUsd * 12 * 100) / 100;
  const remediationHcl = buildFinopsRemediationHclBrowser();
  const markdownReport = [
    `# CostGuard Cloud FinOps Audit — Grade ${grade} (${finopsScore}/100)`,
    `- Est. Savings: $${monthlySavingsUsd.toFixed(2)}/mo ($${annualSavingsUsd.toFixed(2)}/yr) · Findings: ${findings.length}`,
    ...findings.map((f) => `- [${f.severity}] ${f.code} (-$${f.monthlySavingsUsd}/mo): ${f.detail}`),
  ].join("\n");

  return { finopsScore, grade, monthlySavingsUsd, annualSavingsUsd, findings, remediationHcl, markdownReport };
}
