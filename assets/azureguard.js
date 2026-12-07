import { validateLicenseKeyFormat } from "./checkout.js";

export function isAzureGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-AZ-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const STORAGE_PUBLIC_BLOB_RE = /allowBlobPublicAccess\s*:\s*true|minimumTlsVersion\s*:\s*['"]TLS1_[01]['"]/i;
const AZURE_OWNER_CONTRIB_GUID_RE = /(?:8e3af657-a8ff-443c-a75c-2fe8c4bcb635|b24988ac-6180-42a0-ab88-20f7382dd24c|18d7d88d-d35e-4fb5-a5c3-7773c20a72d9)/i;
const NSG_PUBLIC_MGMT_PORT_RE = /access\s*:\s*['"]Allow['"][\s\S]{0,260}?sourceAddressPrefix\s*:\s*['"](?:\*|0\.0\.0\.0\/0|Internet)['"][\s\S]{0,180}?destinationPortRange\s*:\s*['"](?:22|3389|\*)['"]/i;
const KEYVAULT_RESOURCE_RE = /Microsoft\.KeyVault\/vaults/i;
const KEYVAULT_PURGE_PROTECT_RE = /enablePurgeProtection\s*:\s*true/i;
const KEYVAULT_LEGACY_POLICY_RE = /enableRbacAuthorization\s*:\s*false/i;

export function buildHardenedAzureBlueprintBrowser() {
  return `targetScope = 'resourceGroup'

resource stg 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'acmeprodlogs01'
  location: resourceGroup().location
  sku: { name: 'Standard_ZRS' }
  kind: 'StorageV2'
  properties: {
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
  }
}

resource roleBlobReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(stg.id, 'blob-data-reader')
  scope: stg
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1')
    principalId: '00000000-1111-2222-3333-444444444444'
    principalType: 'ServicePrincipal'
  }
}

resource nsg 'Microsoft.Network/networkSecurityGroups@2023-09-01' = {
  name: 'prod-vm-nsg'
  location: resourceGroup().location
  properties: {
    securityRules: [
      {
        name: 'Allow-Bastion-SSH-Only'
        properties: {
          access: 'Allow'
          direction: 'Inbound'
          protocol: 'Tcp'
          sourceAddressPrefix: '10.240.1.0/26'
          destinationPortRange: '22'
        }
      }
    ]
  }
}

resource kv 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: 'acme-prod-kv'
  location: resourceGroup().location
  properties: {
    tenantId: subscription().tenantId
    sku: { family: 'A', name: 'premium' }
    enableRbacAuthorization: true
    enableSoftDelete: true
    enablePurgeProtection: true
    publicNetworkAccess: 'Disabled'
  }
}`;
}

export function auditAzureIacBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (STORAGE_PUBLIC_BLOB_RE.test(raw)) {
    findings.push({
      ruleId: "AZ_STORAGE_PUBLIC_BLOB_ACCESS_ENABLED",
      severity: "critical",
      title: "Azure Storage Account sets `allowBlobPublicAccess: true` or legacy TLS 1.0/1.1, exposing containers publicly!",
      remediation: "Set `allowBlobPublicAccess: false`, `allowSharedKeyAccess: false`, and `minimumTlsVersion: 'TLS1_2'`.",
    });
  }

  if (AZURE_OWNER_CONTRIB_GUID_RE.test(raw)) {
    findings.push({
      ruleId: "AZ_SUBSCRIPTION_WIDE_OWNER_OR_CONTRIBUTOR_ROLE",
      severity: "critical",
      title: "`roleAssignments` grants built-in `Owner` / `Contributor` / `User Access Administrator` GUID!",
      remediation: "Scope `roleAssignments` to target resources using least-privilege data roles (e.g., Storage Blob Data Reader).",
    });
  }

  if (NSG_PUBLIC_MGMT_PORT_RE.test(raw)) {
    findings.push({
      ruleId: "AZ_NSG_OPEN_SSH_OR_RDP_FROM_INTERNET",
      severity: "high",
      title: "Azure NSG allows inbound `'*'` / `'Internet'` / `'0.0.0.0/0'` to SSH (`22`), RDP (`3389`), or wildcard port!",
      remediation: "Restrict inbound management ports to Azure Bastion subnet CIDR or private JIT VNet ranges.",
    });
  }

  if (
    KEYVAULT_RESOURCE_RE.test(raw) &&
    (!KEYVAULT_PURGE_PROTECT_RE.test(raw) || KEYVAULT_LEGACY_POLICY_RE.test(raw))
  ) {
    findings.push({
      ruleId: "AZ_KEYVAULT_MISSING_PURGE_PROTECTION_OR_RBAC",
      severity: "medium",
      title: "`Microsoft.KeyVault/vaults` omits `enablePurgeProtection: true` or disables Azure RBAC authorization!",
      remediation: "Enable `enablePurgeProtection: true`, `enableSoftDelete: true`, and `enableRbacAuthorization: true`.",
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
    safeBlueprint: buildHardenedAzureBlueprintBrowser(),
  };
}
