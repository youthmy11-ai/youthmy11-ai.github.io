import { validateLicenseKeyFormat } from "./checkout.js";

export function isFalcoGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-OS-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const SYSCALL_DROPS_IGNORED_RE = /syscall_event_drops\s*:[\s\S]{0,220}?(?:-\s*ignore\b|actions\s*:\s*\[\s*ignore\s*\])/i;
const CRITICAL_RULE_DISABLED_RE = /-\s*rule\s*:\s*(?:Terminal shell in container|Launch Privileged Container|Write below etc|Contact K8S API Server From Container|Read sensitive file untrusted)[\s\S]{0,180}?enabled\s*:\s*false\b/i;
const GRPC_TCP_EXPOSED_RE = /grpc\s*:[\s\S]{0,180}?bind_address\s*:\s*['"]?0\.0\.0\.0:\d+['"]?/i;
const HTTP_OUTPUT_INSECURE_OR_SECRET_RE = /http_output\s*:[\s\S]{0,240}?url\s*:\s*['"]?(?:http:\/\/[^\s'"]+|https?:\/\/[^\s'"]*(?:token|key|secret|password)=)/i;

export function buildHardenedFalcoBlueprintBrowser() {
  return `# falco.yaml + falco_rules.local.yaml (HARDENED)
engine:
  kind: modern_ebpf
syscall_event_drops:
  threshold: 0.05
  actions:
    - log
    - alert
  rate: 0.03333
  max_burst: 10

grpc:
  enabled: true
  bind_address: "unix:///run/falco/falco.sock"

http_output:
  enabled: true
  url: "https://falcosidekick.security.svc.cluster.local:2801"
  mtls: true

- rule: Terminal shell in container
  enabled: true`;
}

export function auditFalcoCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (SYSCALL_DROPS_IGNORED_RE.test(raw)) {
    findings.push({
      ruleId: "OS_FALCO_DROP_SYSCALL_EVENT_DROPS_IGNORED",
      severity: "critical",
      title: "Falco `syscall_event_drops` sets `actions: [ignore]`, allowing fork/open floods to silently blind eBPF detection!",
      remediation: "Switch to `modern_ebpf` ring buffers and set `syscall_event_drops.actions: [log, alert]` with non-zero rate.",
    });
  }

  if (CRITICAL_RULE_DISABLED_RE.test(raw)) {
    findings.push({
      ruleId: "OS_FALCO_RULE_ENABLED_FALSE_CRITICAL_SHELL_ESCAPE",
      severity: "critical",
      title: "Override file sets `enabled: false` on a critical container shell or host escape rule instead of scoped `exceptions:`!",
      remediation: "Keep core Falco rules `enabled: true` and narrow noisy workloads via structured `exceptions:` blocks.",
    });
  }

  if (GRPC_TCP_EXPOSED_RE.test(raw)) {
    findings.push({
      ruleId: "OS_FALCO_GRPC_OUTPUT_UNIX_OR_MTLS_MISSING",
      severity: "high",
      title: "Falco `grpc` server binds `0.0.0.0:5060` over TCP instead of a root-owned `unix:///run/falco/falco.sock` socket!",
      remediation: "Bind gRPC to `unix:///run/falco/falco.sock` (or enforce strict mTLS client certificates).",
    });
  }

  if (HTTP_OUTPUT_INSECURE_OR_SECRET_RE.test(raw)) {
    findings.push({
      ruleId: "OS_FALCO_HTTP_WEBHOOK_PLAINTEXT_OR_INLINE_TOKEN",
      severity: "medium",
      title: "Falco `http_output.url` streams alerts over cleartext `http://` or embeds an inline query token in `falco.yaml`!",
      remediation: "Use `https://` with `mtls: true` client certificates to Falcosidekick and inject credentials from Secrets.",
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
    safeBlueprint: buildHardenedFalcoBlueprintBrowser(),
  };
}
