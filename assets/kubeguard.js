import { validateLicenseKeyFormat } from "./checkout.js";

const WORKLOAD_KINDS = new Set(["deployment", "statefulset", "daemonset", "job", "cronjob", "pod"]);

export function isKubeGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-KG-") || upper.startsWith("FS-PRO-BUNDLE-");
}

export function buildHardenedK8sSnippetBrowser() {
  return `# Hardened Kubernetes Restricted PodSecurity + Resource & Probe Block
securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  seccompProfile:
    type: RuntimeDefault
containers:
  - name: app
    image: ghcr.io/org/service:v1.4.2
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
    resources:
      requests:
        cpu: "100m"
        memory: "128Mi"
      limits:
        cpu: "500m"
        memory: "256Mi"
    readinessProbe:
      httpGet:
        path: /healthz
        port: 8080
      initialDelaySeconds: 5
      periodSeconds: 10
    livenessProbe:
      httpGet:
        path: /livez
        port: 8080
      initialDelaySeconds: 15
      periodSeconds: 20
`;
}

export function auditK8sManifestBrowser(rawYaml) {
  const docs = String(rawYaml || "")
    .split(/^---\s*$/m)
    .map((d) => d.trim())
    .filter(Boolean);
  const findings = [];

  docs.forEach((doc, idx) => {
    const mKind = doc.match(/^\s*kind:\s*([A-Za-z0-9]+)/m);
    const mName = doc.match(/^\s*name:\s*([A-Za-z0-9._-]+)/m);
    const kind = mKind ? mKind[1] : "Unknown";
    const name = mName ? mName[1] : `doc-${idx + 1}`;
    const resId = `${kind}/${name}`;
    const kindLc = kind.toLowerCase();

    if (kindLc === "configmap") {
      if (/(PASSWORD|SECRET|API_KEY|PRIVATE_KEY|TOKEN)\s*:/i.test(doc)) {
        findings.push({
          severity: "CRITICAL",
          code: "K8S_SECRET_IN_CONFIGMAP",
          resource: resId,
          detail: "Plaintext credential stored inside unencrypted ConfigMap!",
          remediation: "Move sensitive values into a Kubernetes Secret or ExternalSecret.",
        });
      }
      return;
    }

    if (!WORKLOAD_KINDS.has(kindLc)) return;

    if (/\bprivileged:\s*true\b/.test(doc)) {
      findings.push({
        severity: "CRITICAL",
        code: "K8S_PRIVILEGED_CONTAINER",
        resource: resId,
        detail: "Container enables 'privileged: true', allowing host node escape!",
        remediation: "Remove 'privileged: true' and drop ALL capabilities.",
      });
    }
    if (/\b(hostNetwork|hostPID|hostIPC):\s*true\b/.test(doc)) {
      findings.push({
        severity: "CRITICAL",
        code: "K8S_HOST_NAMESPACE_SHARING",
        resource: resId,
        detail: "Workload shares hostNetwork / hostPID / hostIPC!",
        remediation: "Disable host namespace sharing.",
      });
    }
    if (/^\s*hostPath\s*:/m.test(doc)) {
      findings.push({
        severity: "CRITICAL",
        code: "K8S_HOSTPATH_VOLUME_MOUNT",
        resource: resId,
        detail: "Workload mounts node filesystem via 'hostPath'!",
        remediation: "Use PVC, emptyDir, or CSI volumes.",
      });
    }
    if (/image:\s*[^\s:#]+(?::latest|\s*$)/m.test(doc)) {
      findings.push({
        severity: "HIGH",
        code: "K8S_MUTABLE_IMAGE_TAG",
        resource: resId,
        detail: "Container image uses ':latest' or omits version tag.",
        remediation: "Pin immutable SemVer tags or @sha256 digests.",
      });
    }
    if (!/^\s*resources\s*:/m.test(doc) || !/\blimits\s*:/.test(doc)) {
      findings.push({
        severity: "HIGH",
        code: "K8S_MISSING_RESOURCE_LIMITS",
        resource: resId,
        detail: "Workload omits CPU/memory 'resources.limits', risking node OOM kills.",
        remediation: "Set explicit CPU and memory requests & limits.",
      });
    }
    if (!/\brunAsNonRoot:\s*true\b/.test(doc)) {
      findings.push({
        severity: "HIGH",
        code: "K8S_MISSING_RUN_AS_NON_ROOT",
        resource: resId,
        detail: "Workload omits 'runAsNonRoot: true' (violates Restricted PSS).",
        remediation: "Set 'runAsNonRoot: true' and 'allowPrivilegeEscalation: false'.",
      });
    }
    if ((kindLc === "deployment" || kindLc === "statefulset") && !/\breadinessProbe\s*:/.test(doc)) {
      findings.push({
        severity: "WARN",
        code: "K8S_MISSING_READINESS_PROBE",
        resource: resId,
        detail: "Workload omits 'readinessProbe' zero-downtime rollout guard.",
        remediation: "Add HTTP/TCP readinessProbe and livenessProbe.",
      });
    }
  });

  const penalty = findings.reduce(
    (acc, f) => acc + (f.severity === "CRITICAL" ? 35 : f.severity === "HIGH" ? 15 : 6),
    0
  );
  const clusterScore = Math.max(0, Math.min(100, 100 - penalty));
  const grade =
    clusterScore >= 96
      ? "A+"
      : clusterScore >= 88
      ? "A"
      : clusterScore >= 75
      ? "B"
      : clusterScore >= 60
      ? "C"
      : clusterScore >= 40
      ? "D"
      : "F";
  const hardenedSnippetYaml = buildHardenedK8sSnippetBrowser();

  const markdownReport = [
    `# KubeGuard PodSecurity & Reliability Audit — Grade ${grade} (${clusterScore}/100)`,
    "",
    `- Manifest Documents Scanned: ${docs.length} · Findings: ${findings.length}`,
    "",
    "## Findings",
    ...(findings.length
      ? findings.map((f) => `- [${f.severity}] ${f.code} (${f.resource}): ${f.detail} (Fix: ${f.remediation})`)
      : ["- Passed all Kubernetes Restricted PodSecurity, resource-limit & rollout checks!"]),
  ].join("\n");

  return {
    documentsScanned: docs.length,
    clusterScore,
    grade,
    hardenedSnippetYaml,
    findings,
    markdownReport,
  };
}
