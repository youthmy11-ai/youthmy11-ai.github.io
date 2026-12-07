import { validateLicenseKeyFormat } from "./checkout.js";

export function isVertexGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-VX-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const SAFETY_BLOCK_NONE_OR_OFF_RE = /threshold['"]?\s*[=:]\s*['"]?(?:BLOCK_NONE|OFF)['"]?/i;
const BEDROCK_CALL_RE = /bedrock_runtime\.(?:invoke_model|invoke_model_with_response_stream|converse|converse_stream)\s*\(/i;
const GUARDRAIL_CONFIG_PRESENT_RE = /(?:guardrailIdentifier|guardrailConfig)/i;
const UNENCRYPTED_INVOCATION_PII_LOGGING_RE = /(?:textDataDeliveryEnabled['"]?\s*:\s*true|enable_request_response_logging\s*=\s*true)(?![\s\S]{0,200}?(?:kmsKeyId|encryption_spec))/i;
const PUBLIC_ENDPOINT_OR_HIGH_IDLE_REPLICA_RE = /(?:min_replica_count\s*=\s*(?:[4-9]|\d{2,})|network\s*=\s*""|public_endpoint_enabled\s*=\s*true)/i;

export function buildHardenedVertexBlueprintBrowser() {
  return `safety_settings = [{"category": "HARM_CATEGORY_DANGEROUS_CONTENT", "threshold": "BLOCK_LOW_AND_ABOVE"}]
resp = bedrock_runtime.converse(
    modelId="anthropic.claude-3-5-sonnet",
    messages=msgs,
    guardrailConfig={"guardrailIdentifier": "gr-prod-pii-shield", "guardrailVersion": "1"},
)
# Private Service Connect VPC endpoint + KMS CMEK encryptionSpec + min_replica_count = 1`;
}

export function auditVertexCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (SAFETY_BLOCK_NONE_OR_OFF_RE.test(raw)) {
    findings.push({
      ruleId: "VX_VERTEX_SAFETY_THRESHOLD_BLOCK_NONE_OR_OFF",
      severity: "critical",
      title: "Vertex AI `SafetySetting` sets `BLOCK_NONE` / `OFF`, disabling prompt-injection & dangerous-content filters!",
      remediation: "Enforce `BLOCK_LOW_AND_ABOVE` or `BLOCK_MEDIUM_AND_ABOVE` across all Vertex AI harm categories.",
    });
  }

  if (BEDROCK_CALL_RE.test(raw) && !GUARDRAIL_CONFIG_PRESENT_RE.test(raw)) {
    findings.push({
      ruleId: "VX_BEDROCK_INVOKE_MISSING_GUARDRAIL_IDENTIFIER",
      severity: "critical",
      title: "`bedrock_runtime.converse / invoke_model` executes without `guardrailConfig` (`guardrailIdentifier`) PII & jailbreak filtering!",
      remediation: "Attach `guardrailConfig={'guardrailIdentifier': ..., 'guardrailVersion': ...}` with PII redaction enabled.",
    });
  }

  if (UNENCRYPTED_INVOCATION_PII_LOGGING_RE.test(raw)) {
    findings.push({
      ruleId: "VX_MODEL_INVOCATION_LOGGING_RAW_PII_WITHOUT_CMEK",
      severity: "high",
      title: "Cloud GenAI invocation logging (`textDataDeliveryEnabled` / request-response logging) writes raw prompts without KMS CMEK!",
      remediation: "Encrypt invocation S3/BigQuery logs with customer-managed KMS keys (`kmsKeyId` / `encryption_spec`) and scrub PII.",
    });
  }

  if (PUBLIC_ENDPOINT_OR_HIGH_IDLE_REPLICA_RE.test(raw)) {
    findings.push({
      ruleId: "VX_PUBLIC_VERTEX_ENDPOINT_OR_OVERPROVISIONED_GPU_REPLICAS",
      severity: "medium",
      title: "Vertex AI Endpoint exposes `public_endpoint_enabled = true` / empty VPC `network` or pins `min_replica_count >= 4` idle GPUs!",
      remediation: "Deploy Vertex Endpoints via Private Service Connect (`PSC`) and autoscale `min_replica_count = 1`.",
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
    safeBlueprint: buildHardenedVertexBlueprintBrowser(),
  };
}
