import { validateLicenseKeyFormat } from "./checkout.js";

export function isCryptoGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-CY-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const INSECURE_PRNG_RE = /(?:Math\.random\s*\(\s*\)|\brandom\.(?:random|randint|choice|randrange)\s*\()/i;
const NON_CONSTANT_TIME_MAC_RE = /(?:(?:sig|signature|hmac|digest|expectedSig|expected_sig|mac)\w*\s*(?:===|==)\s*\w+|\w+\s*(?:===|==)\s*(?:expectedSig|expected_sig|expectedHmac|computedHmac|digest)\b)/i;
const BROKEN_HASH_OR_CIPHER_RE = /(?:createHash\s*\(\s*['"`](?:md5|sha1)['"`]|\bhashlib\.(?:md5|sha1)\s*\(|aes-(?:128|192|256)-ecb|\bMODE_ECB\b|\bcreateCipher\s*\()/i;
const STATIC_IV_OR_KEY_RE = /(?:Buffer\.alloc\s*\(\s*(?:12|16)\s*,\s*0\s*\)|b['"]\\x00['"]\s*\*\s*(?:12|16)|createCipheriv\s*\(\s*['"`][^'"`]+['"`]\s*,\s*['"`][^'"`]{16,32}['"`])/i;

export function buildHardenedCryptoBlueprintBrowser() {
  return `// Hardened CSPRNG crypto.randomInt + timingSafeEqual + scrypt/Argon2id + Random 96-bit AES-256-GCM Nonce
import crypto from "node:crypto";

export function generateSecureResetToken() {
  const otp6 = String(crypto.randomInt(100_000, 1_000_000));
  const resetToken = crypto.randomBytes(32).toString("base64url");
  return { otp6, resetToken };
}

export function verifyWebhookHmacConstantTime(rawBody, headerHex, secret) {
  const expected = crypto.createHmac("sha256", secret).update(rawBody).digest();
  const actual = Buffer.from(headerHex, "hex");
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

export function hashPasswordScrypt(password) {
  const salt = crypto.randomBytes(16);
  const derived = crypto.scryptSync(password, salt, 64, { N: 32768, r: 8, p: 1 });
  return \`scrypt$32768$8$1$\${salt.toString("base64url")}$\${derived.toString("base64url")}\`;
}

export function encryptFieldAes256Gcm(plaintext, dek32Bytes, tenantAad) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", dek32Bytes, iv);
  cipher.setAAD(Buffer.from(tenantAad, "utf8"));
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return \`\${iv.toString("base64url")}.\${tag.toString("base64url")}.\${ct.toString("base64url")}\`;
}`;
}

export function auditCryptoCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (INSECURE_PRNG_RE.test(active)) {
    findings.push({
      ruleId: "CY_INSECURE_PRNG_TOKEN_OR_OTP",
      severity: "critical",
      title: "Predictable non-cryptographic PRNG (`Math.random()` / `random.randint()`) used in security flow — V8 XorShift128+ state can be reconstructed to predict reset OTPs & tokens!",
      remediation: "Use OS-seeded CSPRNG (`crypto.randomBytes(32)`, `crypto.randomInt()`, `crypto.getRandomValues()`, or Python `secrets.token_urlsafe(32)`).",
    });
  }

  if (NON_CONSTANT_TIME_MAC_RE.test(active) && !active.includes("timingSafeEqual") && !active.includes("compare_digest")) {
    findings.push({
      ruleId: "CY_NON_CONSTANT_TIME_MAC_COMPARISON",
      severity: "critical",
      title: "Direct `===` / `==` comparison on HMAC signature or digest — leaks prefix match latency for byte-by-byte timing forgery!",
      remediation: "Decode digests to raw bytes, verify equal byte length first, and compare via `crypto.timingSafeEqual(a, b)` or `hmac.compare_digest(a, b)`.",
    });
  }

  if (BROKEN_HASH_OR_CIPHER_RE.test(active)) {
    findings.push({
      ruleId: "CY_BROKEN_PASSWORD_HASH_OR_ECB_CIPHER",
      severity: "critical",
      title: "Broken fast digest (`MD5` / `SHA-1`) or unauthenticated `AES-ECB` mode — enables GPU rainbow-table cracking & ciphertext block replay!",
      remediation: "Hash passwords with memory-hard `Argon2id` or `scrypt` (`N>=32768`), and encrypt data using authenticated `AES-256-GCM` with `setAAD()`.",
    });
  }

  if (STATIC_IV_OR_KEY_RE.test(active)) {
    findings.push({
      ruleId: "CY_HARDCODED_KEY_OR_STATIC_ZERO_IV",
      severity: "high",
      title: "Hardcoded string cipher key or static zero IV (`Buffer.alloc(16, 0)`) — nonce reuse under AES-GCM/CTR leaks XOR of plaintexts & auth subkey!",
      remediation: "Fetch 256-bit DEKs from KMS envelope encryption and generate a fresh 96-bit `crypto.randomBytes(12)` IV per encryption call.",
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
    hardenedCrypto: buildHardenedCryptoBlueprintBrowser(),
  };
}
