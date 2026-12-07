import { validateLicenseKeyFormat } from "./checkout.js";

export function isHarborGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-HB-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const PUBLIC_PULL_OR_MUTABLE_TAG_RE = /(?:['"]?public['"]?\s*[:=]\s*['"]?true['"]?|image_tag_mutability\s*=\s*['"]MUTABLE['"])/i;
const MISSING_COSIGN_OR_PREVENT_VUL_RE = /(?:enable_content_trust(?:_cosign)?\s*[:=]\s*['"]?false['"]?|prevent_vul\s*[:=]\s*['"]?false['"]?|scan_on_push\s*=\s*false\b)/i;
const DEFAULT_HARBOR_ADMIN_OR_HTTP_ONLY_RE = /(?:harbor_admin_password\s*:\s*['"]?Harbor12345['"]?|^\s*http\s*:\s*\r?\n\s*port\s*:\s*80\b(?![\s\S]{0,180}?https\s*:))/im;
const UNEXPIRING_WILDCARD_ROBOT_RE = /(?:duration\s*[:=]\s*-1\b|resource\s*[:=]\s*['"]\*['"])/i;

export function buildHardenedHarborBlueprintBrowser() {
  return `# harbor.yml + project metadata + aws_ecr_repository (HARDENED)
hostname: registry.prod.corp
https:
  port: 443
  certificate: /etc/harbor/tls/harbor.crt
  private_key: /etc/harbor/tls/harbor.key
harbor_admin_password: "\${HARBOR_ADMIN_VAULT_SECRET}"

project_metadata:
  public: "false"
  enable_content_trust_cosign: "true"
  prevent_vul: "true"
  severity: "high"
  auto_scan: "true"

image_tag_mutability = "IMMUTABLE"
scan_on_push = true

robot_account:
  name: "robot$payments-release"
  duration: 30
  permissions:
    - resource: "/project/payments/repository"
      action: "push"`;
}

export function auditHarborCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (PUBLIC_PULL_OR_MUTABLE_TAG_RE.test(raw)) {
    findings.push({
      ruleId: "HB_REGISTRY_PUBLIC_ANONYMOUS_PULL_OR_MUTABLE_TAGS",
      severity: "critical",
      title: "OCI registry project enables anonymous `public: true` pulls or `image_tag_mutability = \"MUTABLE\"` tag overwrites!",
      remediation: "Set `public: \"false\"` and enforce Harbor Tag Immutability Rules / `image_tag_mutability = \"IMMUTABLE\"`.",
    });
  }

  if (MISSING_COSIGN_OR_PREVENT_VUL_RE.test(raw)) {
    findings.push({
      ruleId: "HB_MISSING_COSIGN_CONTENT_TRUST_AND_VULN_PREVENT_PULL",
      severity: "critical",
      title: "Registry disables Sigstore `enable_content_trust_cosign` or `prevent_vul` deployment blocking on HIGH/CRITICAL CVEs!",
      remediation: "Enable `enable_content_trust_cosign: \"true\"`, `prevent_vul: \"true\"`, `severity: \"high\"`, and `auto_scan: \"true\"`.",
    });
  }

  if (DEFAULT_HARBOR_ADMIN_OR_HTTP_ONLY_RE.test(raw)) {
    findings.push({
      ruleId: "HB_HARBOR_DEFAULT_ADMIN_PASSWORD_OR_HTTP_CORE",
      severity: "high",
      title: "`harbor.yml` ships default `Harbor12345` admin credentials or serves `docker login` tokens over cleartext port 80!",
      remediation: "Configure `https:` TLS 1.3 certificates in `harbor.yml` and inject rotated admin secrets from Vault/KMS.",
    });
  }

  if (UNEXPIRING_WILDCARD_ROBOT_RE.test(raw)) {
    findings.push({
      ruleId: "HB_UNEXPIRING_ROBOT_ACCOUNT_WILDCARD_PUSH",
      severity: "medium",
      title: "Harbor CI robot account uses `duration: -1` (never expires) or wildcard `resource: \"*\"` push permissions!",
      remediation: "Set bounded `duration: 30` days (or OIDC federation) and scope robot push permissions to one repository.",
    });
  }

  const penalty = findings.reduce(
    (sum, f) => sum + (f.severity === "critical" ? 32 : f.severity === "high" ? 20 : 15),
    0
  );
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 95 ? "A+" : score >= 85 ? "A" : score >= 70 ? "B" : score >= 50 ? "C" : "F";
  return {
    score,
    grade,
    findings,
    safeBlueprint: buildHardenedHarborBlueprintBrowser(),
  };
}
