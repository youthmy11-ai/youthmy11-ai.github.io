import { validateLicenseKeyFormat } from "./checkout.js";

export function isKubeRbacGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-KT-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const CLUSTER_ADMIN_OR_ANON_BIND_RE = /(?:name\s*:\s*cluster-admin|system:(?:unauthenticated|anonymous))/i;
const ESCALATION_VERBS_OR_SECRETS_WILDCARD_RE = /(?:verbs\s*:\s*\[[^\]]*["'](?:\*|escalate|bind|impersonate)["']|pods\/exec)/i;
const AUTOMOUNT_SA_TOKEN_RE = /automountServiceAccountToken\s*:\s*true/i;
const WEBHOOK_FAILURE_IGNORE_RE = /failurePolicy\s*:\s*Ignore/i;

export function buildHardenedKubeRbacBlueprintBrowser() {
  return `# Hardened CIS Kubernetes Namespace-Scoped Role + Non-Automounted SA + Fail-Closed Webhook
kind: ServiceAccount
metadata:
  name: checkout-reader-sa
  namespace: prod
automountServiceAccountToken: false
---
kind: Role
metadata:
  name: checkout-configmap-reader
  namespace: prod
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["checkout-runtime-cfg"]
    verbs: ["get"]
---
kind: ValidatingWebhookConfiguration
webhooks:
  - name: policy.acme.io
    failurePolicy: Fail`;
}

export function auditKubeRbacCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .join("\n");

  const findings = [];

  if (CLUSTER_ADMIN_OR_ANON_BIND_RE.test(active)) {
    findings.push({
      ruleId: "KT_CLUSTER_ADMIN_OR_UNAUTHENTICATED_BINDING",
      severity: "critical",
      title: "`ClusterRoleBinding` grants `cluster-admin` or binds `system:unauthenticated` / `anonymous` subjects!",
      remediation: "Replace `ClusterRoleBinding`/`cluster-admin` with a namespace-scoped `Role` + `RoleBinding` on a dedicated workload ServiceAccount.",
    });
  }

  if (ESCALATION_VERBS_OR_SECRETS_WILDCARD_RE.test(active)) {
    findings.push({
      ruleId: "KT_RBAC_ESCALATION_VERBS_OR_PODS_EXEC",
      severity: "critical",
      title: "RBAC role grants wildcard `\"*\"`, `escalate`/`bind`/`impersonate` verbs, or `pods/exec` takeover rights!",
      remediation: "Restrict RBAC verbs to explicit read/list operations and pin sensitive objects via `resourceNames`.",
    });
  }

  if (WEBHOOK_FAILURE_IGNORE_RE.test(active)) {
    findings.push({
      ruleId: "KT_ADMISSION_WEBHOOK_FAILURE_POLICY_IGNORE",
      severity: "high",
      title: "Admission webhook sets `failurePolicy: Ignore`, allowing security policy bypass during API latency spikes!",
      remediation: "Set `failurePolicy: Fail` on security admission webhooks with redundant HA webhook replicas.",
    });
  }

  if (AUTOMOUNT_SA_TOKEN_RE.test(active)) {
    findings.push({
      ruleId: "KT_AUTOMOUNT_SERVICE_ACCOUNT_TOKEN_ENABLED",
      severity: "medium",
      title: "ServiceAccount or Pod sets `automountServiceAccountToken: true`, exposing projected JWTs to SSRF/LFI!",
      remediation: "Set `automountServiceAccountToken: false` by default unless the pod explicitly calls the Kubernetes API.",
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
    hardenedKubeRbac: buildHardenedKubeRbacBlueprintBrowser(),
  };
}
