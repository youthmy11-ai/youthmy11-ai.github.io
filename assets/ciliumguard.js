import { validateLicenseKeyFormat } from "./checkout.js";

export function isCiliumGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-CL-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const WORLD_OR_ZERO_CIDR_POLICY_RE = /(?:toEntities\s*:[\s\S]{0,60}?-\s*world\b|fromEntities\s*:[\s\S]{0,60}?-\s*world\b|(?:fromCIDR|toCIDR)\s*:[\s\S]{0,60}?0\.0\.0\.0\/0)/i;
const HUBBLE_PLAINTEXT_OR_PUBLIC_RELAY_RE = /hubble\s*:[\s\S]{0,220}?(?:listenHost\s*:\s*0\.0\.0\.0|tls\s*:[\s\S]{0,40}?enabled\s*:\s*false)/i;
const POLICY_ENFORCEMENT_NEVER_RE = /(?:policyEnforcementMode|enable-policy)\s*[:=]\s*['"]?never['"]?/i;
const WORKLOAD_CAP_BPF_ESCAPE_RE = /capabilities\s*:[\s\S]{0,80}?add\s*:[^\]]*(?:CAP_BPF|CAP_SYS_ADMIN|BPF|SYS_ADMIN)/i;

export function buildHardenedCiliumBlueprintBrowser() {
  return `policyEnforcementMode: "always"
encryption: { enabled: true, type: wireguard }
hubble:
  relay: { enabled: true, listenHost: 127.0.0.1 }
  tls: { enabled: true }
---
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
spec:
  egress:
    - toFQDNs: [{ matchName: "api.stripe.com" }]
      toPorts: [{ ports: [{ port: "443", protocol: TCP }] }]`;
}

export function auditCiliumCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (WORLD_OR_ZERO_CIDR_POLICY_RE.test(raw)) {
    findings.push({
      ruleId: "CL_CILIUM_NETWORK_POLICY_WORLD_OR_0_0_0_0_BYPASS",
      severity: "critical",
      title: "`CiliumNetworkPolicy` grants `toEntities: [world]` or `0.0.0.0/0` CIDR, allowing unrestricted internet C2 egress/ingress!",
      remediation: "Restrict external egress via `toFQDNs` (`matchName`) + `toPorts: [443]` instead of `world` / `0.0.0.0/0`.",
    });
  }

  if (HUBBLE_PLAINTEXT_OR_PUBLIC_RELAY_RE.test(raw)) {
    findings.push({
      ruleId: "CL_HUBBLE_RELAY_0_0_0_0_OR_TLS_DISABLED_FLOW_LEAK",
      severity: "critical",
      title: "Cilium Hubble Relay binds `0.0.0.0` or sets `hubble.tls.enabled: false`, streaming L7 HTTP/DNS flows in cleartext!",
      remediation: "Enable mutual TLS (`hubble.tls.enabled: true` with auto/cert-manager) and bind Relay to `127.0.0.1`.",
    });
  }

  if (POLICY_ENFORCEMENT_NEVER_RE.test(raw)) {
    findings.push({
      ruleId: "CL_POLICY_ENFORCEMENT_MODE_NEVER_FIREWALL_DISABLED",
      severity: "high",
      title: "Cilium sets `policyEnforcementMode: never`, disabling all Kubernetes `NetworkPolicy` and `CiliumNetworkPolicy` drops!",
      remediation: "Set `policyEnforcementMode: default` or `always` and enable WireGuard node-to-node encryption.",
    });
  }

  if (WORKLOAD_CAP_BPF_ESCAPE_RE.test(raw)) {
    findings.push({
      ruleId: "CL_WORKLOAD_CAP_BPF_OR_SYS_ADMIN_KERNEL_ESCAPE",
      severity: "medium",
      title: "Workload pod adds `CAP_BPF` / `CAP_SYS_ADMIN`, permitting arbitrary kernel eBPF kprobe attachment & packet sniffing!",
      remediation: "Drop all Linux capabilities (`drop: [ALL]`) on application pods; reserve `CAP_BPF` strictly for `kube-system` Cilium DaemonSets.",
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
    safeBlueprint: buildHardenedCiliumBlueprintBrowser(),
  };
}
