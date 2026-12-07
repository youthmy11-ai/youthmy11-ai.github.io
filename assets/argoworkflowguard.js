import { validateLicenseKeyFormat } from "./checkout.js";

export function isArgoWorkflowGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-AR-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const WF_PARAM_SHELL_INJECTION_RE = /(?:sh|bash)\s*,\s*-c[\s\S]{0,180}?(?:\{\{\s*(?:workflow|inputs)\.parameters\.|\$\(params\.)/i;
const PRIVILEGED_DIND_OR_SOCK_RE = /(?:docker:dind|privileged\s*:\s*true|\/var\/run\/docker\.sock)/i;
const ADMIN_SA_OR_AUTOMOUNT_TRUE_RE = /(?:serviceAccountName\s*:\s*['"]?(?:default|argo-admin|cluster-admin)['"]?|automountServiceAccountToken\s*:\s*true)/i;
const INSECURE_ARTIFACT_REPO_RE = /insecure\s*:\s*true/i;

export function buildHardenedArgoWorkflowBlueprintBrowser() {
  return `apiVersion: argoproj.io/v1alpha1
kind: Workflow
spec:
  serviceAccountName: wf-runner-minimal
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    seccompProfile: { type: RuntimeDefault }
  templates:
    - name: build
      container:
        image: gcr.io/kaniko-project/executor:v1.23.2
        env: [{ name: TARGET_BRANCH, value: "{{workflow.parameters.git_branch}}" }]
        command: ["/kaniko/executor", "--context=dir:///workspace"]`;
}

export function auditArgoWorkflowCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (WF_PARAM_SHELL_INJECTION_RE.test(raw)) {
    findings.push({
      ruleId: "AR_WORKFLOW_PARAMETER_SHELL_COMMAND_INJECTION",
      severity: "critical",
      title: "Argo Workflow / Tekton Task interpolates `{{workflow.parameters.*}}` / `$(params.*)` directly into `sh -c`!",
      remediation: "Pass workflow/webhook parameters via container `env:` variables and reference `\"$TARGET_BRANCH\"` safely.",
    });
  }

  if (PRIVILEGED_DIND_OR_SOCK_RE.test(raw)) {
    findings.push({
      ruleId: "AR_PRIVILEGED_DIND_OR_DOCKER_SOCK_NODE_ESCAPE",
      severity: "critical",
      title: "CI workflow pod runs `docker:dind` with `privileged: true` or mounts `/var/run/docker.sock` (host node takeover)!",
      remediation: "Replace privileged Docker-in-Docker with rootless Kaniko or BuildKit (`runAsNonRoot: true`).",
    });
  }

  if (ADMIN_SA_OR_AUTOMOUNT_TRUE_RE.test(raw)) {
    findings.push({
      ruleId: "AR_OVERPRIVILEGED_SA_OR_AUTOMOUNT_TOKEN_EXPOSED",
      severity: "high",
      title: "Workflow step uses `default`/`argo-admin` ServiceAccount or sets `automountServiceAccountToken: true`!",
      remediation: "Bind a minimal dedicated `ServiceAccount` (`wf-runner-minimal`) and set `automountServiceAccountToken: false`.",
    });
  }

  if (INSECURE_ARTIFACT_REPO_RE.test(raw)) {
    findings.push({
      ruleId: "AR_ARTIFACT_REPOSITORY_PLAINTEXT_INSECURE_S3",
      severity: "medium",
      title: "Argo artifact repository sets `insecure: true`, transmitting build tarballs & credentials over cleartext HTTP!",
      remediation: "Enforce HTTPS (`insecure: false`) and SSE-KMS encryption on S3/MinIO/GCS artifact buckets.",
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
    safeBlueprint: buildHardenedArgoWorkflowBlueprintBrowser(),
  };
}
