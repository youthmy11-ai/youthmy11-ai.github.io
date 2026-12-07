import { validateLicenseKeyFormat } from "./checkout.js";

export function isConsulGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-HX-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const ACL_DEFAULT_ALLOW_OR_DISABLED_RE = /(?:default_policy\s*=\s*['"]allow['"]|acl\s*\{[\s\S]{0,120}?enabled\s*=\s*false\b)/i;
const RAW_EXEC_OR_SCRIPT_CHECKS_RE = /(?:driver\s*=\s*['"]raw_exec['"]|enable_(?:local_)?script_checks\s*=\s*true\b)/i;
const MISSING_MTLS_OR_PUBLIC_CLIENT_RE = /(?:verify_incoming\s*=\s*false\b|verify_outgoing\s*=\s*false\b|client_addr\s*=\s*['"]0\.0\.0\.0['"])/i;
const INLINE_MANAGEMENT_TOKEN_RE = /(?:initial_management|master|agent_master|replication)\s*=\s*['"][0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}['"]/i;

export function buildHardenedConsulBlueprintBrowser() {
  return `# consul.hcl + nomad.hcl + jobspec (HARDENED)
client_addr = "127.0.0.1"
enable_local_script_checks = false
enable_script_checks = false
encrypt = "\${CONSUL_GOSSIP_KEY_FILE}"

tls {
  defaults {
    verify_incoming = true
    verify_outgoing = true
    verify_server_hostname = true
  }
}

acl {
  enabled = true
  default_policy = "deny"
}

task "batch-runner" {
  driver = "docker"
}`;
}

export function auditConsulCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (ACL_DEFAULT_ALLOW_OR_DISABLED_RE.test(raw)) {
    findings.push({
      ruleId: "HX_CONSUL_NOMAD_ACL_DEFAULT_POLICY_ALLOW",
      severity: "critical",
      title: "Consul / Nomad `acl` sets `default_policy = \"allow\"` or `enabled = false`, granting anonymous KV & job control!",
      remediation: "Enable `acl { enabled = true, default_policy = \"deny\" }` across all Consul & Nomad server/client agents.",
    });
  }

  if (RAW_EXEC_OR_SCRIPT_CHECKS_RE.test(raw)) {
    findings.push({
      ruleId: "HX_NOMAD_RAW_EXEC_DRIVER_OR_CONSUL_SCRIPT_CHECKS",
      severity: "critical",
      title: "Config enables Nomad `driver = \"raw_exec\"` or Consul `enable_script_checks = true` unisolated host RCE!",
      remediation: "Set `enable_script_checks = false`, disable `raw_exec`, and run workloads inside isolated `docker` / `exec` drivers.",
    });
  }

  if (MISSING_MTLS_OR_PUBLIC_CLIENT_RE.test(raw)) {
    findings.push({
      ruleId: "HX_MISSING_GOSSIP_ENCRYPT_AND_VERIFY_MTLS",
      severity: "high",
      title: "Agent binds `client_addr = \"0.0.0.0\"` or sets `verify_incoming = false` / `verify_outgoing = false` without RPC mTLS!",
      remediation: "Bind `client_addr = \"127.0.0.1\"` and enforce `verify_incoming = true`, `verify_outgoing = true`, `verify_server_hostname = true`.",
    });
  }

  if (INLINE_MANAGEMENT_TOKEN_RE.test(raw)) {
    findings.push({
      ruleId: "HX_INLINE_ACL_MASTER_TOKEN_IN_HCL_CONFIG",
      severity: "medium",
      title: "HCL config embeds a plaintext UUID `initial_management` / `master` ACL token in version control!",
      remediation: "Bootstrap ACL tokens via Vault Consul/Nomad secret engines or systemd `LoadCredential` outside Git.",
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
    safeBlueprint: buildHardenedConsulBlueprintBrowser(),
  };
}
