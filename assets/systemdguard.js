import { validateLicenseKeyFormat } from "./checkout.js";

export function isSystemdGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-WD-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const ROOT_OR_NO_USER_SANDBOX_RE = /^\s*User\s*=\s*root\b/im;
const DANGEROUS_AMBIENT_CAPS_RE = /(?:AmbientCapabilities|CapabilityBoundingSet)\s*=[^\r\n]*(?:CAP_SYS_ADMIN|CAP_SYS_PTRACE|CAP_DAC_OVERRIDE|CAP_NET_ADMIN|CAP_NET_RAW)/i;
const SERVICE_SECTION_RE = /\[Service\]/i;
const HARDENING_TRIO_RE = /(?=[\s\S]*NoNewPrivileges\s*=\s*(?:yes|true))(?=[\s\S]*ProtectSystem\s*=\s*(?:strict|full))(?=[\s\S]*PrivateTmp\s*=\s*(?:yes|true))/i;
const INLINE_ENV_SECRET_RE = /^\s*Environment\s*=\s*['"]?[A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|API_KEY)[A-Z0-9_]*\s*=/im;

export function buildHardenedSystemdBlueprintBrowser() {
  return `[Unit]
Description=Hardened Billing Worker Daemon

[Service]
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
LoadCredentialEncrypted=api_token:/etc/credstore.encrypted/api_token
ExecStart=/usr/local/bin/billing-worker`;
}

export function auditSystemdCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (ROOT_OR_NO_USER_SANDBOX_RE.test(raw)) {
    findings.push({
      ruleId: "WD_SYSTEMD_SERVICE_RUNS_AS_ROOT_USER",
      severity: "critical",
      title: "systemd `[Service]` explicitly sets `User=root` instead of `DynamicUser=yes` or a dedicated non-login account!",
      remediation: "Enable `DynamicUser=yes` (or dedicated system user) so daemon RCE cannot immediately overwrite `/etc`.",
    });
  }

  if (DANGEROUS_AMBIENT_CAPS_RE.test(raw)) {
    findings.push({
      ruleId: "WD_DANGEROUS_CAP_SYS_ADMIN_OR_NET_RAW_GRANTED",
      severity: "critical",
      title: "Unit grants `CAP_SYS_ADMIN` / `CAP_SYS_PTRACE` / `CAP_NET_RAW`, enabling namespace escape and raw packet capture!",
      remediation: "Set empty `CapabilityBoundingSet=` (or minimal `CAP_NET_BIND_SERVICE` only).",
    });
  }

  if (SERVICE_SECTION_RE.test(raw) && !HARDENING_TRIO_RE.test(raw)) {
    findings.push({
      ruleId: "WD_MISSING_PROTECT_SYSTEM_STRICT_AND_NO_NEW_PRIVILEGES",
      severity: "high",
      title: "systemd `[Service]` omits `NoNewPrivileges=yes`, `ProtectSystem=strict`, or `PrivateTmp=yes` mount-namespace isolation!",
      remediation: "Add `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, and `PrivateDevices=yes`.",
    });
  }

  if (INLINE_ENV_SECRET_RE.test(raw)) {
    findings.push({
      ruleId: "WD_INLINE_ENVIRONMENT_SECRET_EXPOSED_VIA_DBUS_SHOW",
      severity: "medium",
      title: "Unit embeds plaintext credentials in `Environment=` (world-readable via `systemctl show` / `/proc/<pid>/environ`)!",
      remediation: "Provision secrets via `LoadCredential=` or TPM-backed `LoadCredentialEncrypted=`.",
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
    safeBlueprint: buildHardenedSystemdBlueprintBrowser(),
  };
}
