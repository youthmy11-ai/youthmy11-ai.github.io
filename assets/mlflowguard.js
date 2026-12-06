import { validateLicenseKeyFormat } from "./checkout.js";

export function isMlflowGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-ML-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const TRUST_REMOTE_OR_UNSAFE_PYFUNC_RE = /(?:trust_remote_code\s*=\s*True|mlflow\.(?:pyfunc|sklearn)\.load_model\s*\()/i;
const OPEN_TRACKING_OR_RAY_RE = /(?:mlflow\s+server\b[^\r\n]*--host\s+0\.0\.0\.0(?![^\r\n]*--app-name\s+basic-auth)|ray\s+start\b[^\r\n]*--dashboard-host\s*=?\s*0\.0\.0\.0)/i;
const UNSAFE_TORCH_CHECKPOINT_RE = /torch\.load\s*\((?![^\)]*weights_only\s*=\s*True)/i;
const LOG_PARAM_SECRET_RE = /mlflow\.log_params?\s*\([^\)]*(?:api_key|secret|password|token|private_key)/i;

export function buildHardenedMlflowBlueprintBrowser() {
  return `# CMD: mlflow server --host 127.0.0.1 --port 5000 --app-name basic-auth
import mlflow
from safetensors.torch import load_file
from transformers import AutoModelForCausalLM

mlflow.log_param("model_revision_sha", "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3")
model = AutoModelForCausalLM.from_pretrained(
    "org/custom-llm",
    revision="a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",
    trust_remote_code=False,
    use_safetensors=True,
)
ckpt = load_file("weights/adapter_checkpoint.safetensors")`;
}

export function auditMlflowCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (TRUST_REMOTE_OR_UNSAFE_PYFUNC_RE.test(raw)) {
    findings.push({
      ruleId: "ML_TRUST_REMOTE_CODE_OR_CLOUDPICKLE_MODEL_RCE",
      severity: "critical",
      title: "Model loader enables `trust_remote_code=True` or deserializes untrusted `mlflow.pyfunc`/`sklearn` cloudpickle artifacts!",
      remediation: "Set `trust_remote_code=False`, pin exact commit `revision` SHAs, and load `Safetensors` / `ONNX` weights.",
    });
  }

  if (OPEN_TRACKING_OR_RAY_RE.test(raw)) {
    findings.push({
      ruleId: "ML_UNAUTHENTICATED_TRACKING_SERVER_OR_RAY_DASHBOARD",
      severity: "critical",
      title: "`mlflow server` or Ray Dashboard binds `0.0.0.0` without `--app-name basic-auth` / mTLS gateway!",
      remediation: "Bind MLflow/Ray to `127.0.0.1` behind an authenticated OIDC proxy and enable `--app-name basic-auth`.",
    });
  }

  if (UNSAFE_TORCH_CHECKPOINT_RE.test(raw)) {
    findings.push({
      ruleId: "ML_TORCH_LOAD_MISSING_WEIGHTS_ONLY_SAFE_TENSORS",
      severity: "high",
      title: "`torch.load()` invoked without `weights_only=True`, allowing arbitrary Python pickle RCE inside `.pt`/`.bin` files!",
      remediation: "Migrate checkpoints to `safetensors.torch.load_file()` or pass `weights_only=True` to `torch.load()`.",
    });
  }

  if (LOG_PARAM_SECRET_RE.test(raw)) {
    findings.push({
      ruleId: "ML_PLAINTEXT_SECRET_LOGGED_TO_MLFLOW_TRACKING",
      severity: "medium",
      title: "API key, token, or cloud secret recorded via `mlflow.log_param`/`log_params` into cleartext Tracking DB!",
      remediation: "Never pass credentials to `mlflow.log_param()`; inject secrets solely via runtime Secret Manager env vars.",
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
    safeBlueprint: buildHardenedMlflowBlueprintBrowser(),
  };
}
