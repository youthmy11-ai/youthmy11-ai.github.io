import { validateLicenseKeyFormat } from "./checkout.js";

export function isIamGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-IM-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const GITHUB_OIDC_RE = /token\.actions\.githubusercontent\.com/i;
const GITHUB_SUB_CLAIM_RE = /token\.actions\.githubusercontent\.com:sub\s*['"]?\s*:\s*['"]repo:[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+:/i;
const WILDCARD_SUB_ANY_ORG_RE = /token\.actions\.githubusercontent\.com:sub\s*['"]?\s*:\s*['"](?:\*|repo:\*)/i;
const ADMIN_ACTION_STAR_RE = /"Action"\s*:\s*(?:"\*"|"iam:\*"|\[[^\]]*"(?:\*|iam:\*)"[^\]]*\])/i;
const RESOURCE_STAR_RE = /"Resource"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])/i;
const PASSROLE_RE = /iam:PassRole/i;
const COMPUTE_SPAWN_RE = /(?:lambda:CreateFunction|ec2:RunInstances|ecs:RegisterTaskDefinition|glue:CreateDevEndpoint)/i;
const PASSED_TO_SERVICE_RE = /iam:PassedToService/i;
const PUBLIC_PRINCIPAL_STAR_RE = /"Principal"\s*:\s*(?:"\*"|\{\s*"AWS"\s*:\s*"\*"\s*\})/i;
const EXTERNAL_ID_ORG_RE = /(?:sts:ExternalId|aws:PrincipalOrgID)/i;
const KMS_S3_WIDE_RE = /(?:kms:Decrypt|s3:GetObject)/i;
const VIA_SERVICE_RE = /kms:ViaService/i;

export function buildHardenedIamBlueprintBrowser() {
  return `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:acme-corp/payments-api:environment:production"
        }
      }
    },
    {
      "Effect": "Allow",
      "Action": ["s3:PutObject"],
      "Resource": "arn:aws:s3:::acme-prod-artifacts/releases/*"
    }
  ]
}`;
}

export function auditIamPolicyBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?<!:)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (GITHUB_OIDC_RE.test(active) && (WILDCARD_SUB_ANY_ORG_RE.test(active) || !GITHUB_SUB_CLAIM_RE.test(active))) {
    findings.push({
      ruleId: "IM_OIDC_MISSING_SUB_REPO_CLAIM_ANY_REPO_TAKEOVER",
      severity: "critical",
      title: "GitHub Actions OIDC trust policy omits strict `token.actions.githubusercontent.com:sub` `repo:org/repo:...` claim — ANY public GitHub repository can assume this cloud role!",
      remediation: "Require both `:aud` == `sts.amazonaws.com` and `:sub` == `repo:your-org/your-repo:environment:production` inside `Condition`.",
    });
  }

  if (PUBLIC_PRINCIPAL_STAR_RE.test(active) && !EXTERNAL_ID_ORG_RE.test(active)) {
    findings.push({
      ruleId: "IM_ASSUME_ROLE_PRINCIPAL_AWS_STAR_PUBLIC",
      severity: "critical",
      title: "Trust policy sets `Principal: '*'` / `AWS: '*'` without `aws:PrincipalOrgID` or `sts:ExternalId` — unauthenticated cross-account role assumption!",
      remediation: "Pin `Principal` to explicit account ARNs and enforce `aws:PrincipalOrgID` + `sts:ExternalId`.",
    });
  }

  if (ADMIN_ACTION_STAR_RE.test(active) && RESOURCE_STAR_RE.test(active)) {
    findings.push({
      ruleId: "IM_WILDCARD_ACTION_OR_ADMIN_RESOURCE_STAR",
      severity: "critical",
      title: "IAM policy grants wildcard `Action: '*'` / `iam:*` on `Resource: '*'` — full cloud account takeover upon token leak!",
      remediation: "Scope `Action` to minimum service verbs and pin `Resource` to exact bucket/table/key ARNs.",
    });
  }

  if (PASSROLE_RE.test(active) && COMPUTE_SPAWN_RE.test(active) && !PASSED_TO_SERVICE_RE.test(active)) {
    findings.push({
      ruleId: "IM_PASSROLE_LAMBDA_EC2_PRIVILEGE_ESCALATION",
      severity: "high",
      title: "`iam:PassRole` combined with `lambda:CreateFunction` / `ec2:RunInstances` without `iam:PassedToService` — classic IAM shadow-admin privilege escalation!",
      remediation: "Restrict `iam:PassRole` `Resource` to a single non-admin execution role ARN and require `iam:PassedToService`.",
    });
  }

  if (KMS_S3_WIDE_RE.test(active) && RESOURCE_STAR_RE.test(active) && !VIA_SERVICE_RE.test(active)) {
    findings.push({
      ruleId: "IM_KMS_S3_DECRYPT_STAR_WITHOUT_CONDITION",
      severity: "medium",
      title: "`kms:Decrypt` / `s3:GetObject` granted on `Resource: '*'` without `kms:ViaService` condition — broad cross-bucket data exfiltration radius",
      remediation: "Pin KMS key & S3 bucket ARNs explicitly and enforce `kms:ViaService` conditions.",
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
    hardenedIam: buildHardenedIamBlueprintBrowser(),
  };
}
