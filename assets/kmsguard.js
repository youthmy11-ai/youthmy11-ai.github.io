import { validateLicenseKeyFormat } from "./checkout.js";

export function isKmsGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-KM-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const UNAUTH_CIPHER_RE = /aes-(?:128|192|256)-(?:ecb|cbc|ctr)\b|AES\.MODE_(?:ECB|CBC)/i;
const STATIC_NONCE_RE = /(?:Buffer\.alloc\s*\(\s*1[26]\b|new\s+Uint8Array\s*\(\s*12\s*\)|Math\.random\s*\(|iv\s*[:=]\s*['"][0-9a-fA-F]{12,32}['"])/i;
const GCM_DECIPHER_RE = /createDecipheriv\s*\(\s*['"]aes-\d+-gcm['"]/i;
const SET_AUTH_TAG_RE = /\.setAuthTag\s*\(/i;
const KMS_CALL_RE = /\b(?:generateDataKey|GenerateDataKey|kms\.decrypt|kms\.encrypt)\b/;
const KMS_AAD_RE = /\b(?:EncryptionContext|setAAD|associated_data)\b/;
const KMS_ROTATION_OFF_RE = /(?:enable_key_rotation|KeyRotationEnabled)\s*[:=]\s*(?:false|False)\b/;

export function buildHardenedKmsBlueprintBrowser() {
  return `// Hardened Envelope Encryption (CSPRNG 96-bit IV + 16B AuthTag + Tenant AAD Binding)
import crypto from "node:crypto";

export async function encryptTenantSecret(kms, keyId, tenantId, recordId, plaintext) {
  const context = { tenant_id: String(tenantId), record_id: String(recordId) };
  const { Plaintext: dek, CiphertextBlob: wrappedDek } = await kms.generateDataKey({
    KeyId: keyId,
    KeySpec: "AES_256",
    EncryptionContext: context,
  });
  const iv = crypto.randomBytes(12);
  const aad = Buffer.from(JSON.stringify(context), "utf8");
  const cipher = crypto.createCipheriv("aes-256-gcm", dek, iv, { authTagLength: 16 });
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  dek.fill(0);
  return { wrappedDek, iv, tag, ct };
}

export async function decryptTenantSecret(kms, wrappedDek, tenantId, recordId, iv, tag, ct) {
  if (tag.byteLength !== 16) throw new Error("Invalid 128-bit GCM authTag length");
  const context = { tenant_id: String(tenantId), record_id: String(recordId) };
  const { Plaintext: dek } = await kms.decrypt({ CiphertextBlob: wrappedDek, EncryptionContext: context });
  const decipher = crypto.createDecipheriv("aes-256-gcm", dek, iv, { authTagLength: 16 });
  decipher.setAAD(Buffer.from(JSON.stringify(context), "utf8"));
  decipher.setAuthTag(tag);
  const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
  dek.fill(0);
  return pt.toString("utf8");
}
// Terraform: resource "aws_kms_key" "cmk" { enable_key_rotation = true }`;
}

export function auditKmsCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?<!:)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (UNAUTH_CIPHER_RE.test(active)) {
    findings.push({
      ruleId: "KM_UNAUTHENTICATED_CBC_OR_ECB_CIPHER",
      severity: "critical",
      title: "Unauthenticated `AES-CBC` / `AES-ECB` / `AES-CTR` mode detected — vulnerable to padding-oracle & ciphertext malleability!",
      remediation: "Upgrade to authenticated encryption (`aes-256-gcm` with 16-byte authTag or `chacha20-poly1305`).",
    });
  }

  if (STATIC_NONCE_RE.test(active)) {
    findings.push({
      ruleId: "KM_STATIC_OR_PREDICTABLE_GCM_NONCE_REUSE",
      severity: "critical",
      title: "Static zero `Buffer.alloc(12)` or `Math.random()` IV/nonce detected — a single AES-GCM nonce reuse leaks plaintext & authentication key `H`!",
      remediation: "Mint a fresh 12-byte CSPRNG nonce (`crypto.randomBytes(12)`) per encryption call.",
    });
  }

  if (GCM_DECIPHER_RE.test(active) && !SET_AUTH_TAG_RE.test(active)) {
    findings.push({
      ruleId: "KM_GCM_DECIPHER_MISSING_SET_AUTH_TAG",
      severity: "critical",
      title: "`createDecipheriv('aes-*-gcm')` omits `decipher.setAuthTag(tag)` (with strict 16-byte length check) — bypasses AEAD integrity!",
      remediation: "Assert `tag.byteLength === 16` and call `decipher.setAuthTag(tag)` before `decipher.final()`.",
    });
  }

  if (KMS_CALL_RE.test(active) && !KMS_AAD_RE.test(active)) {
    findings.push({
      ruleId: "KM_MISSING_TENANT_ENCRYPTION_CONTEXT_AAD",
      severity: "high",
      title: "KMS `GenerateDataKey` / `decrypt` omits `EncryptionContext` + `setAAD` — allows cross-tenant confused-deputy ciphertext swapping!",
      remediation: "Bind `{ tenant_id, record_id }` into both KMS `EncryptionContext` and local AEAD `cipher.setAAD()`.",
    });
  }

  if (KMS_ROTATION_OFF_RE.test(raw)) {
    findings.push({
      ruleId: "KM_DISABLED_CMK_AUTOMATIC_KEY_ROTATION",
      severity: "medium",
      title: "Cloud KMS Customer Managed Key disables automatic annual rotation (`enable_key_rotation = false`)",
      remediation: "Set `enable_key_rotation = true` (AWS KMS transparently retains old backing keys for decryption).",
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
    hardenedBlueprint: buildHardenedKmsBlueprintBrowser(),
  };
}
