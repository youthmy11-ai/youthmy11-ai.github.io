import { validateLicenseKeyFormat } from "./checkout.js";

export function isVaultGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-VA-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const VAULT_WILDCARD_OR_SUDO_RE = /(?:path\s+["'](?:\*|secret\/\*)["']|capabilities\s*=\s*\[[^\]]*["']sudo["'])/i;
const STATIC_VAULT_TOKEN_OR_NO_TLS_RE = /(?:tls_disable\s*=\s*(?:1|true|["']true["'])|VAULT_TOKEN\s*=\s*["']?(?:hvs\.|s\.[A-Za-z0-9]{16,}|root))/i;
const INFINITE_TTL_RE = /token_max_ttl\s*=\s*["']?0(?:s|m|h)?["']?/i;
const UNSCOPED_CLUSTER_SECRET_STORE_RE = /kind\s*:\s*ClusterSecretStore/i;
const NAMESPACE_CONDITION_RE = /namespaces\s*:/i;

export function buildHardenedVaultBlueprintBrowser() {
  return `# Hardened HashiCorp Vault TLS 1.3 + Scoped KVv2 Read-Only Policy + Bounded JWT/Kubernetes Auth
listener "tcp" {
  address         = "127.0.0.1:8200"
  tls_disable     = 0
  tls_min_version = "tls13"
  tls_cert_file   = "/etc/vault/tls/server.crt"
  tls_key_file    = "/etc/vault/tls/server.key"
}

path "secret/data/prod/checkout-api/*" {
  capabilities = ["read"]
}

token_ttl     = "15m"
token_max_ttl = "1h"
kind: SecretStore
conditions:
  - namespaces: ["prod-checkout"]`;
}

export function auditVaultCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (STATIC_VAULT_TOKEN_OR_NO_TLS_RE.test(active)) {
    findings.push({
      ruleId: "VA_TLS_DISABLED_OR_STATIC_ROOT_VAULT_TOKEN",
      severity: "critical",
      title: "Vault listener disables TLS (`tls_disable = 1`) or embeds static `hvs.`/`root` `VAULT_TOKEN`!",
      remediation: "Enforce `tls_disable = 0` with TLS 1.3 and authenticate workloads via short-lived Kubernetes/OIDC/IAM roles.",
    });
  }

  if (VAULT_WILDCARD_OR_SUDO_RE.test(active)) {
    findings.push({
      ruleId: "VA_WILDCARD_SECRET_PATH_OR_SUDO_CAPABILITY",
      severity: "critical",
      title: "Vault HCL policy grants wildcard `path \"secret/*\"` or administrative `\"sudo\"` capability!",
      remediation: "Scope KVv2 policies to exact service prefixes (`path \"secret/data/<env>/<service>/*\"`) with `[\"read\"]` only.",
    });
  }

  if (UNSCOPED_CLUSTER_SECRET_STORE_RE.test(active) && !NAMESPACE_CONDITION_RE.test(active)) {
    findings.push({
      ruleId: "VA_UNSCOPED_K8S_CLUSTER_SECRET_STORE",
      severity: "high",
      title: "ExternalSecrets `ClusterSecretStore` lacks `spec.conditions.namespaces` guard allowing cross-namespace secret theft!",
      remediation: "Prefer namespace-scoped `SecretStore` or restrict `ClusterSecretStore` with explicit `conditions.namespaces`.",
    });
  }

  if (INFINITE_TTL_RE.test(active)) {
    findings.push({
      ruleId: "VA_INFINITE_TOKEN_MAX_TTL_NON_EXPIRING_LEASE",
      severity: "medium",
      title: "Vault role configures `token_max_ttl = 0`, issuing non-expiring secret leases!",
      remediation: "Set bounded `token_ttl` (`15m`) and `token_max_ttl` (`<= 1h`) with automatic lease renewal.",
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
    hardenedVault: buildHardenedVaultBlueprintBrowser(),
  };
}
