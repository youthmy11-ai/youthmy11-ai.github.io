import { validateLicenseKeyFormat } from "./checkout.js";

export function isCloudRunGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-CN-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const ALLUSERS_OR_UNAUTH_RE = /(?:--allow-unauthenticated|\ballUsers\b|INGRESS_TRAFFIC_ALL)/i;
const DEFAULT_COMPUTE_SA_RE = /-compute@developer\.gserviceaccount\.com/i;
const MAX_SCALE_GUARD_RE = /(?:autoscaling\.knative\.dev\/maxScale|max_instance_count|--max-instances)/i;
const PLAINTEXT_SECRET_ENV_RE = /name\s*:\s*["']?(?:[A-Z0-9_]*(?:SECRET|PASSWORD|PRIVATE_KEY|API_KEY|TOKEN)[A-Z0-9_]*)["']?\s*\r?\n\s*value\s*:/i;

export function buildHardenedCloudRunBlueprintBrowser() {
  return `# Hardened Google Cloud Run v2: Authenticated IAM + Dedicated Least-Privilege SA + maxScale Cap + Secret Manager
# gcloud run deploy billing-worker --no-allow-unauthenticated --ingress=internal --max-instances=20
apiVersion: serving.knative.dev/v1
kind: Service
metadata:
  annotations:
    run.googleapis.com/ingress: internal
spec:
  template:
    metadata:
      annotations:
        autoscaling.knative.dev/maxScale: "20"
    spec:
      serviceAccountName: billing-worker-sa@acme-prod.iam.gserviceaccount.com
      containers:
        - image: us-docker.pkg.dev/acme/app/worker@sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
          env:
            - name: STRIPE_SECRET_KEY
              valueFrom:
                secretKeyRef:
                  name: prod-stripe-secret
                  key: "1"`;
}

export function auditCloudRunCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (ALLUSERS_OR_UNAUTH_RE.test(raw)) {
    findings.push({
      ruleId: "CN_ALLUSERS_UNAUTHENTICATED_INVOKER_EXPOSED",
      severity: "critical",
      title: "Cloud Run service grants `--allow-unauthenticated` / `allUsers` IAM invoker or public `INGRESS_TRAFFIC_ALL`!",
      remediation: "Enforce `--no-allow-unauthenticated` + internal/LB ingress on internal APIs, webhooks, and workers.",
    });
  }

  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .join("\n");

  if (DEFAULT_COMPUTE_SA_RE.test(active)) {
    findings.push({
      ruleId: "CN_DEFAULT_COMPUTE_SERVICE_ACCOUNT_OVERPRIVILEGED",
      severity: "critical",
      title: "Cloud Run revision runs as default `*-compute@developer.gserviceaccount.com` (often holding project `roles/editor`)!",
      remediation: "Bind a dedicated per-service IAM ServiceAccount with minimal `secretAccessor` / `cloudsql.client` roles.",
    });
  }

  if (active.trim() && !MAX_SCALE_GUARD_RE.test(raw)) {
    findings.push({
      ruleId: "CN_MISSING_MAX_SCALE_DENIAL_OF_WALLET",
      severity: "high",
      title: "Cloud Run service omits `maxScale` / `max_instance_count`, risking 1,000-container DDoS bill shock!",
      remediation: "Set explicit `autoscaling.knative.dev/maxScale` (or `--max-instances`) matched to DB pool limits.",
    });
  }

  if (PLAINTEXT_SECRET_ENV_RE.test(active)) {
    findings.push({
      ruleId: "CN_PLAINTEXT_SECRET_IN_ENV_VALUE_REVISION_SPEC",
      severity: "medium",
      title: "Secret credential hardcoded in plaintext `env.value` (visible in Cloud Run revision YAML & Audit Logs)!",
      remediation: "Mount secrets from GCP Secret Manager via `valueFrom.secretKeyRef` pinned to an immutable version.",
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
    hardenedCloudRun: buildHardenedCloudRunBlueprintBrowser(),
  };
}
