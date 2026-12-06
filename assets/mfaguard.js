import { validateLicenseKeyFormat } from "./checkout.js";

export function isMfaGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-MF-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const PRE_MFA_FULL_SESSION_RE = /req\.session\.userId\s*=\s*[\s\S]{0,180}?\bmfaRequired\b/i;
const TOTP_VERIFY_CALL_RE = /(?:totp\.verify\s*\(|authenticator\.(?:check|verify)\s*\(|pyotp\.TOTP\s*\([^)]*\)\.verify\s*\()/i;
const PLAINTEXT_BACKUP_OR_TOTP_DB_RE = /(?:\bbackupCodes\s*:\s*req\.body|\bdata\s*:\s*\{[^}]*\btotpSecret\s*:)/i;
const EXCESSIVE_TOTP_WINDOW_RE = /\b(?:window|valid_window)\s*[:=]\s*(?:[3-9]|\d{2,})\b/i;

export function buildHardenedMfaBlueprintBrowser() {
  return `// Hardened Scoped Pre-Auth Challenge Ticket + Atomic Redis RFC 6238 Step Lock (window<=1) + Hashed Backup Codes
import crypto from "node:crypto";

export async function verifyTotpOnceAtomically(redis, speakeasy, userId, decryptedBase32Secret, code) {
  const delta = speakeasy.totp.verifyDelta({
    secret: decryptedBase32Secret,
    encoding: "base32",
    token: code,
    window: 1,
  });
  if (!delta) throw new Error("INVALID_TOTP_CODE");
  const currentStep = Math.floor(Date.now() / 30_000) + delta.delta;
  const stepLock = await redis.set(\`totp:used:\${userId}:\${currentStep}\`, "1", { NX: true, EX: 120 });
  if (!stepLock) throw new Error("TOTP_REPLAY_BLOCKED_RFC6238");
  return true;
}

export function hashBackupCodesSha256(codes, pepper) {
  return codes.map((c) => crypto.createHmac("sha256", pepper).update(c.trim().toUpperCase()).digest("hex"));
}`;
}

export function auditMfaCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (PRE_MFA_FULL_SESSION_RE.test(active)) {
    findings.push({
      ruleId: "MF_FULL_SESSION_ISSUED_BEFORE_MFA_STEP",
      severity: "critical",
      title: "`req.session.userId` set BEFORE MFA verification with only a client JSON `mfaRequired` flag — attackers ignore the MFA screen and call authenticated APIs directly!",
      remediation: "Issue a short-lived `pre_mfa_pending` ticket (`scope: 'mfa_challenge_only'`, 5m TTL) and mint `req.session.userId` ONLY after TOTP/WebAuthn passes.",
    });
  }

  if (TOTP_VERIFY_CALL_RE.test(active) && !active.includes("totp:used:") && !active.includes("lastUsedStep") && !active.includes("NX")) {
    findings.push({
      ruleId: "MF_TOTP_REPLAY_MISSING_STEP_CONSUMPTION_LOCK",
      severity: "high",
      title: "TOTP verified without atomic `(userId, timeStep)` consumption lock — intercepted 6-digit codes can be replayed across the 30s–90s window (RFC 6238 §5.2)!",
      remediation: "Lock `totp:used:${userId}:${step}` with Redis `SET ... NX EX 120` (or monotonic `last_totp_step` DB check) so each code works at most once.",
    });
  }

  if (PLAINTEXT_BACKUP_OR_TOTP_DB_RE.test(active)) {
    findings.push({
      ruleId: "MF_PLAINTEXT_TOTP_SECRET_OR_UNHASHED_BACKUP_CODES",
      severity: "critical",
      title: "MFA `backupCodes` or `totpSecret` persisted directly without HMAC/Argon2 hashing or KMS envelope encryption — DB read leaks bypass 2FA for every user!",
      remediation: "Encrypt `totpSecret` via AES-256-GCM / KMS envelope keys and store one-time `backupCodes` exclusively as salted hashes.",
    });
  }

  if (EXCESSIVE_TOTP_WINDOW_RE.test(active)) {
    findings.push({
      ruleId: "MF_EXCESSIVE_TOTP_DRIFT_WINDOW",
      severity: "high",
      title: "TOTP `window` / `valid_window` set to `>= 3` (`window: 10` = +/- 5 minutes) — widens brute-force & phishing replay validity up to 21 simultaneous codes!",
      remediation: "Restrict RFC 6238 drift tolerance to `window: 1` (+/- 30 seconds).",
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
    hardenedMfa: buildHardenedMfaBlueprintBrowser(),
  };
}
