import { validateLicenseKeyFormat } from "./checkout.js";

export function isTerraGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-TG-") || upper.startsWith("FS-PRO-BUNDLE-");
}

export function buildHardenedHclRemediationBrowser() {
  return `# CIS-Hardened AWS S3 + RDS + SecurityGroup Terraform Baseline
resource "aws_s3_bucket_public_access_block" "lockdown" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_db_instance" "prod" {
  publicly_accessible = false
  storage_encrypted   = true
  deletion_protection = true
}
`;
}

export function auditTerraformHclBrowser(rawHcl) {
  const cleaned = String(rawHcl || "").replace(/#[^\r\n]*/g, "");
  const resBlocks = [...cleaned.matchAll(/\bresource\s+"([^"]+)"\s+"([^"]+)"/g)];
  const findings = [];

  if (/acl\s*=\s*"public-read(?:-write)?"/.test(cleaned) || /block_public_(?:acls|policy)\s*=\s*false/.test(cleaned)) {
    findings.push({
      severity: "CRITICAL",
      code: "TF_PUBLIC_STORAGE_BUCKET",
      detail: "S3/GCS bucket grants public-read ACL or disables public access block!",
      remediation: "Enforce aws_s3_bucket_public_access_block with all 4 flags = true.",
    });
  }

  if (/0\.0\.0\.0\/0/.test(cleaned) && /(?:from_port|to_port)\s*=\s*(?:22|3389|5432|3306|6379|27017|0)\b/.test(cleaned)) {
    findings.push({
      severity: "CRITICAL",
      code: "TF_WORLD_OPEN_ADMIN_OR_DB_PORT",
      detail: "Security group exposes SSH/RDP/DB port (22/3389/5432/3306/6379) to 0.0.0.0/0!",
      remediation: "Restrict ingress CIDRs to private VPC or VPN subnets.",
    });
  }

  const hasWildAction = /(?:\\?"Action\\?"|\bactions?)\s*[:=]\s*(?:\[\s*)?\\?"\*\\?"/i.test(cleaned);
  const hasWildResource = /(?:\\?"Resource\\?"|\bresources?)\s*[:=]\s*(?:\[\s*)?\\?"\*\\?"/i.test(cleaned);
  if (hasWildAction && hasWildResource) {
    findings.push({
      severity: "CRITICAL",
      code: "TF_IAM_WILDCARD_ADMIN_POLICY",
      detail: 'IAM policy grants "Action": "*" on "Resource": "*", enabling full account takeover!',
      remediation: "Scope IAM actions and resource ARNs to explicit least privilege.",
    });
  }

  if (/publicly_accessible\s*=\s*true/.test(cleaned)) {
    findings.push({
      severity: "CRITICAL",
      code: "TF_PUBLIC_RDS_DATABASE",
      detail: "Managed RDS database sets publicly_accessible = true!",
      remediation: "Set publicly_accessible = false inside a private DB subnet.",
    });
  }

  if (/(?:storage_encrypted|encrypted)\s*=\s*false/.test(cleaned)) {
    findings.push({
      severity: "HIGH",
      code: "TF_UNENCRYPTED_VOLUME_OR_DB",
      detail: "Resource disables encryption at rest (encrypted = false).",
      remediation: "Enable KMS storage_encrypted = true.",
    });
  }

  if (/\b(?:password|master_password|secret_key)\s*=\s*"[^"${]{4,}"/i.test(cleaned)) {
    findings.push({
      severity: "CRITICAL",
      code: "TF_HARDCODED_PLAINTEXT_SECRET",
      detail: "Plaintext password hardcoded in .tf/.tfvars (leaks into terraform.tfstate)!",
      remediation: "Inject secrets dynamically via Secrets Manager or KMS.",
    });
  }

  const penalty = findings.reduce(
    (acc, f) => acc + (f.severity === "CRITICAL" ? 35 : f.severity === "HIGH" ? 16 : 7),
    0
  );
  const securityScore = Math.max(0, Math.min(100, 100 - penalty));
  const grade =
    securityScore >= 96
      ? "A+"
      : securityScore >= 88
      ? "A"
      : securityScore >= 75
      ? "B"
      : securityScore >= 60
      ? "C"
      : securityScore >= 40
      ? "D"
      : "F";
  const hardenedHcl = buildHardenedHclRemediationBrowser();

  const markdownReport = [
    `# TerraGuard CIS Cloud IaC Audit — Grade ${grade} (${securityScore}/100)`,
    "",
    `- Terraform Resources Parsed: ${resBlocks.length} · Findings: ${findings.length}`,
    "",
    "## Findings",
    ...(findings.length
      ? findings.map((f) => `- [${f.severity}] ${f.code}: ${f.detail} (Fix: ${f.remediation})`)
      : ["- Zero CIS cloud misconfigurations detected — ready for terraform apply!"]),
  ].join("\n");

  return {
    resourcesDetected: resBlocks.length,
    securityScore,
    grade,
    hardenedHcl,
    findings,
    markdownReport,
  };
}
