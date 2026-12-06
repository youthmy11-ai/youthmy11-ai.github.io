import { validateLicenseKeyFormat } from "./checkout.js";

export function isSmtpGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-EM-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const CRLF_HEADER_INJECTION_RE = /(?:(?:Subject|Reply-To|From|Bcc|Cc)\s*:\s*[^\n]*?(?:\$\{req\.|\{req|\+\s*req\.)|sendmail\s*\([^)]*f['"`]Subject:)/i;
const RAW_RECIPIENT_ARRAY_BOMB_RE = /(?:(?:\bto|\bcc|\bbcc)\s*:\s*req\.(?:body|query)\.[a-z0-9_]+|Destination\s*:\s*\{\s*ToAddresses\s*:\s*req\.body\.)/i;
const INSECURE_SMTP_TLS_RE = /(?:port\s*:\s*25\b|rejectUnauthorized\s*:\s*false|smtplib\.SMTP\s*\([^)]*25\))/i;
const CLICK_TRACKING_AUTH_LEAK_RE = /(?:clickTracking\s*:\s*\{\s*enable\s*:\s*true|trackClicks\s*:\s*true|click_tracking\s*=\s*True)/i;

export function buildHardenedSmtpBlueprintBrowser() {
  return `// Hardened SMTPS :465 TLS 1.3 + CRLF Header Scrubber + Scalar Recipient + Click-Tracking Off
import nodemailer from "nodemailer";
import { z } from "zod";

const SafeSingleEmail = z.string().trim().email().max(254).refine((v) => !/[\\r\\n]/.test(v));

export const mailTransport = nodemailer.createTransport({
  host: "smtp.acme.io",
  port: 465,
  secure: true,
  requireTLS: true,
  tls: { minVersion: "TLSv1.3", rejectUnauthorized: true },
});

export function stripHeaderCrlf(value) {
  return String(value ?? "").replace(/[\\r\\n]+/g, " ").slice(0, 140);
}

export async function sendPasswordResetSafe(userRecord) {
  const verifiedRecipient = SafeSingleEmail.parse(userRecord.email);
  await mailTransport.sendMail({
    from: '"Acme Security" <security@acme.io>',
    to: verifiedRecipient,
    subject: stripHeaderCrlf("Reset your Acme account password"),
    trackingSettings: { clickTracking: { enable: false }, openTracking: { enable: false } },
    text: "Use your one-time reset code at https://app.acme.io/reset (expires in 15 minutes).",
  });
}`;
}

export function auditSmtpCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (CRLF_HEADER_INJECTION_RE.test(active) && !active.includes("stripHeaderCrlf")) {
    findings.push({
      ruleId: "EM_CRLF_SMTP_HEADER_BCC_INJECTION",
      severity: "critical",
      title: "User input interpolated into RFC 5322 email header (`CWE-93`) — `\\r\\nBcc: attacker@evil.io` exfiltrates password-reset emails!",
      remediation: "Strip all `\\r` and `\\n` bytes from `Subject` / `Reply-To` / display names and never construct raw MIME headers via templates.",
    });
  }

  if (RAW_RECIPIENT_ARRAY_BOMB_RE.test(active)) {
    findings.push({
      ruleId: "EM_UNVALIDATED_RECIPIENT_ARRAY_SPAM_AMPLIFICATION",
      severity: "critical",
      title: "Unvalidated `req.body.to` / `req.body.bcc` passed directly to mailer — array payload turns endpoint into a 10,000-recipient spam cannon!",
      remediation: "Resolve the recipient string from your authenticated DB record or validate a single scalar email via `z.string().email()`.",
    });
  }

  if (INSECURE_SMTP_TLS_RE.test(active)) {
    findings.push({
      ruleId: "EM_INSECURE_PORT25_OR_DISABLED_SMTP_TLS_VERIFY",
      severity: "high",
      title: "Cleartext SMTP port `25` or `rejectUnauthorized: false` exposes SMTP relay credentials & auth tokens to MITM!",
      remediation: "Use implicit SMTPS `:465` (`secure: true`) or mandatory STARTTLS `:587` (`requireTLS: true, rejectUnauthorized: true`).",
    });
  }

  if (CLICK_TRACKING_AUTH_LEAK_RE.test(active)) {
    findings.push({
      ruleId: "EM_AUTH_LINK_EXPOSED_TO_ESP_CLICK_TRACKING",
      severity: "medium",
      title: "ESP `clickTracking` enabled on transactional auth/reset email — rewrites secret URLs & pre-burns one-time magic links!",
      remediation: "Disable `clickTracking` and `openTracking` on all password-reset, magic-link, and OTP transactional emails.",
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
    hardenedSmtp: buildHardenedSmtpBlueprintBrowser(),
  };
}
