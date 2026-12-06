import { validateLicenseKeyFormat } from "./checkout.js";

export function isHelmGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-HM-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const UNQUOTED_VALUES_RE = /:\s*\{\{-?\s*\.Values\.[A-Za-z0-9_.]+\s*-?\}\}\s*$/m;
const FLOATING_TAG_RE = /tag\s*:\s*['"]?(?:latest|main|master|dev|edge)['"]?\b/i;
const DIGEST_PIN_RE = /sha256:[0-9a-fA-F]{64}/;
const PLAINTEXT_SECRET_RE = /(?:password|apiKey|api_key|secretKey|jwtSecret|botToken)\s*:\s*['"][^'"$]{6,}['"]/i;
const ARGO_DEFAULT_PRUNE_RE = /project\s*:\s*default[\s\S]{0,260}?prune\s*:\s*true/i;
const SCHEMA_OR_REQUIRED_RE = /(?:values\.schema\.json|\brequired\s+")/;

export function buildHardenedHelmBlueprintBrowser() {
  return `# Hardened Helm values.yaml + Quoted Template + Scoped ArgoCD AppProject
# values.schema.json: enforced
image:
  repository: ghcr.io/acme/pay-api
  digest: "sha256:4f8d9c12ab34ef5678901234567890abcdef1234567890abcdef1234567890ab"
database:
  existingSecret: "pay-api-db-credentials"
---
apiVersion: v1
kind: ConfigMap
data:
  LOG_LEVEL: {{ required "logLevel is required" .Values.logLevel | quote }}
---
apiVersion: argoproj.io/v1alpha1
kind: Application
spec:
  project: payments-restricted
  syncPolicy:
    syncOptions:
      - PrunePropagationPolicy=foreground
      - ServerSideApply=true`;
}

export function auditHelmGitopsBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .join("\n");

  const findings = [];

  if (UNQUOTED_VALUES_RE.test(active)) {
    findings.push({
      ruleId: "HM_UNQUOTED_HELM_VALUES_YAML_INJECTION",
      severity: "critical",
      title: "Unquoted `{{ .Values.* }}` scalar in Helm template allows newline YAML key injection (`privileged: true` / `hostPID: true`)!",
      remediation: "Always pipe scalar Helm values through `| quote` (e.g., `{{ .Values.logLevel | quote }}`).",
    });
  }

  if (PLAINTEXT_SECRET_RE.test(active)) {
    findings.push({
      ruleId: "HM_PLAINTEXT_SECRET_IN_VALUES_YAML",
      severity: "critical",
      title: "Plaintext credential (`password` / `apiKey` / `secretKey`) hardcoded inside `values.yaml` — permanently leaked in Git & Helm release Secrets!",
      remediation: "Reference `existingSecret` provisioned via ExternalSecrets Operator, SealedSecrets, or SOPS.",
    });
  }

  if (ARGO_DEFAULT_PRUNE_RE.test(active)) {
    findings.push({
      ruleId: "HM_ARGOCD_DEFAULT_PROJECT_AUTO_PRUNE_BLAST_RADIUS",
      severity: "critical",
      title: "ArgoCD `Application` uses unrestricted `project: default` with `automated.prune: true` — an empty Git path or bad commit deletes live cluster resources!",
      remediation: "Bind a least-privilege `AppProject` with explicit `destinations`/`sourceRepos` and protect stateful kinds from auto-prune.",
    });
  }

  if (FLOATING_TAG_RE.test(active) && !DIGEST_PIN_RE.test(active)) {
    findings.push({
      ruleId: "HM_FLOATING_MUTABLE_IMAGE_TAG",
      severity: "high",
      title: "Mutable container `tag: latest/main` without `@sha256:...` digest breaks GitOps rollback determinism & enables tag hijacking",
      remediation: "Pin immutable `sha256` image digests in `values.yaml`.",
    });
  }

  if ((active.includes(".Values.") || active.includes("image:")) && !SCHEMA_OR_REQUIRED_RE.test(raw)) {
    findings.push({
      ruleId: "HM_MISSING_VALUES_SCHEMA_OR_REQUIRED_GUARD",
      severity: "medium",
      title: "Helm chart omits `values.schema.json` / `required` guards — empty overrides silently render broken manifests",
      remediation: "Ship `values.schema.json` and wrap mandatory scalars in `{{ required ... }}`.",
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
    hardenedGitops: buildHardenedHelmBlueprintBrowser(),
  };
}
