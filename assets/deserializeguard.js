import { validateLicenseKeyFormat } from "./checkout.js";

export function isDeserializeGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-DS-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const PICKLE_OR_TORCH_RCE_RE = /(?:\b(?:pickle|cPickle|dill|cloudpickle|shelve)\.loads?\s*\(|\bjoblib\.load\s*\(|\btorch\.load\s*\((?![^)]*weights_only\s*=\s*True))/i;
const UNSAFE_YAML_RE = /(?:\byaml\.unsafe_load\s*\(|\byaml\.load\s*\((?![^)]*(?:SafeLoader|CSafeLoader)))/i;
const PROTO_POLLUTION_MERGE_RE = /(?:\bnode-serialize\b|\.unserialize\s*\(|for\s*\(\s*(?:const|let|var)\s+\w+\s+in\s+\w+\s*\)\s*\{[^}]*\[\s*\w+\s*\]\s*=)/i;
const PROTO_GUARD_RE = /__proto__/i;
const OBJECT_STREAM_GADGET_RE = /(?:\bnew\s+ObjectInputStream\s*\(|\bunserialize\s*\(\s*\$_(?:POST|GET|COOKIE|REQUEST)|\bBinaryFormatter\b|\benableDefaultTyping\s*\()/i;

export function buildHardenedDeserializeBlueprintBrowser() {
  return `// Hardened Safe-Tensor, SafeLoader & Null-Prototype Schema Deserialization
import yaml
from safetensors.torch import load_file

cfg = yaml.safe_load(raw_yaml_text)
tensors = load_file("verified_lora.safetensors")

const FORBIDDEN_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);
export function safeAssignClean(src) {
  const out = Object.create(null);
  for (const [k, v] of Object.entries(src)) {
    if (!FORBIDDEN_PROTO_KEYS.has(k)) out[k] = v;
  }
  return out;
}`;
}

export function auditDeserializeCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?<!:)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (PICKLE_OR_TORCH_RCE_RE.test(active)) {
    findings.push({
      ruleId: "DS_UNSAFE_PYTHON_PICKLE_OR_TORCH_LOAD_RCE",
      severity: "critical",
      title: "Unsafe `pickle.loads` / `joblib.load` or `torch.load` without `weights_only=True` — arbitrary `__reduce__` RCE!",
      remediation: "Migrate ML checkpoints to `safetensors`, enforce `torch.load(..., weights_only=True)`, and parse state via JSON/MsgPack + Pydantic.",
    });
  }

  if (UNSAFE_YAML_RE.test(active)) {
    findings.push({
      ruleId: "DS_UNSAFE_YAML_LOAD_WITHOUT_SAFELOADER",
      severity: "critical",
      title: "`yaml.load()` / `yaml.unsafe_load()` without `SafeLoader` — executes `!!python/object/apply:os.system` RCE payloads!",
      remediation: "Always call `yaml.safe_load(raw)` or `yaml.load(raw, Loader=yaml.CSafeLoader)`.",
    });
  }

  if (PROTO_POLLUTION_MERGE_RE.test(active) && !PROTO_GUARD_RE.test(active)) {
    findings.push({
      ruleId: "DS_JS_PROTOTYPE_POLLUTION_UNSAFE_DEEP_MERGE",
      severity: "high",
      title: "Unfiltered `for..in` dynamic key assignment or `unserialize()` without `__proto__`/`constructor` guard — Prototype Pollution!",
      remediation: "Allocate `Object.create(null)`, iterate with `Object.entries()`, and reject `__proto__`, `constructor` & `prototype` keys.",
    });
  }

  if (OBJECT_STREAM_GADGET_RE.test(active)) {
    findings.push({
      ruleId: "DS_JAVA_PHP_DOTNET_OBJECT_STREAM_RCE",
      severity: "critical",
      title: "Polymorphic binary/object deserialization (`ObjectInputStream`, PHP `unserialize($_...)`, `BinaryFormatter` / `enableDefaultTyping`) — gadget-chain RCE!",
      remediation: "Replace native object streams with strict schema-validated JSON / Protobuf contracts.",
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
    hardenedDeserialize: buildHardenedDeserializeBlueprintBrowser(),
  };
}
