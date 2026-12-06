import { validateLicenseKeyFormat } from "./checkout.js";

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const SSN_RE = /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const CARD_CANDIDATE_RE = /\b(?:\d[ -]*?){13,19}\b/g;
const PHONE_RE = /(?<!\d)(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)/g;

export function isPiiMaskPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-PM-") || upper.startsWith("FS-PRO-BUNDLE-");
}

function saltedHashHex12(salt, category, rawVal) {
  const input = `${salt || "forgesuite-qa-salt"}|${category}|${String(rawVal).trim().toLowerCase()}`;
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < input.length; i += 1) {
    const c = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b) >>> 0;
  }
  return h1.toString(16).padStart(8, "0") + (h2 & 0xffff).toString(16).padStart(4, "0");
}

export function isValidLuhnBrowser(digits) {
  if (!/^\d{13,19}$/.test(digits)) return false;
  let total = 0;
  for (let i = 0; i < digits.length; i += 1) {
    let n = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    total += n;
  }
  return total % 10 === 0;
}

export function computeLuhnCheckDigitBrowser(prefix15) {
  let total = 0;
  for (let i = 0; i < prefix15.length; i += 1) {
    let n = Number(prefix15[prefix15.length - 1 - i]);
    if (i % 2 === 0) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    total += n;
  }
  return String((10 - (total % 10)) % 10);
}

export function anonymizeTextPayloadBrowser(rawText, projectSalt = "forgesuite-qa-salt") {
  const countsByType = { email: 0, creditCard: 0, ssn: 0, phone: 0, ipv4: 0 };

  let out = String(rawText || "").replace(EMAIL_RE, (val) => {
    if (val.endsWith("@anon.example")) return val;
    countsByType.email += 1;
    const h = saltedHashHex12(projectSalt, "email", val).slice(0, 10);
    return `usr_${h}@anon.example`;
  });

  out = out.replace(SSN_RE, (val) => {
    countsByType.ssn += 1;
    const num = parseInt(saltedHashHex12(projectSalt, "ssn", val).slice(0, 8), 16);
    return `900-${String(10 + (num % 89)).padStart(2, "0")}-${String(1000 + (num % 8999)).padStart(4, "0")}`;
  });

  out = out.replace(CARD_CANDIDATE_RE, (rawVal) => {
    const digits = rawVal.replace(/\D/g, "");
    if (!isValidLuhnBrowser(digits)) return rawVal;
    countsByType.creditCard += 1;
    const num = parseInt(saltedHashHex12(projectSalt, "card", digits).slice(0, 11), 16);
    const body11 = String(num % 100000000000).padStart(11, "0");
    const prefix15 = `4111${body11}`;
    const full16 = prefix15 + computeLuhnCheckDigitBrowser(prefix15);
    return rawVal.includes("-")
      ? `${full16.slice(0, 4)}-${full16.slice(4, 8)}-${full16.slice(8, 12)}-${full16.slice(12, 16)}`
      : full16;
  });

  out = out.replace(PHONE_RE, (val) => {
    if (val.includes("-555-01")) return val;
    countsByType.phone += 1;
    const h = parseInt(saltedHashHex12(projectSalt, "phone", val).slice(0, 4), 16);
    return `+1-202-555-01${String(h % 100).padStart(2, "0")}`;
  });

  out = out.replace(IPV4_RE, (val) => {
    if (val.startsWith("127.") || val.startsWith("0.") || val.startsWith("198.51.100.")) return val;
    countsByType.ipv4 += 1;
    const h = parseInt(saltedHashHex12(projectSalt, "ip", val).slice(0, 4), 16);
    return `198.51.100.${(h % 253) + 1}`;
  });

  const totalReplacements =
    countsByType.email + countsByType.creditCard + countsByType.ssn + countsByType.phone + countsByType.ipv4;

  const markdownSummary = [
    `# PiiMask Deterministic GDPR / HIPAA Anonymization — ${totalReplacements} Tokens Replaced`,
    "",
    `- Emails (@anon.example): ${countsByType.email} · Luhn Cards (4111-...): ${countsByType.creditCard} · SSNs: ${countsByType.ssn} · Phones: ${countsByType.phone} · IPv4: ${countsByType.ipv4}`,
    "- Referential Join Integrity: Preserved via project salt across SQL, CSV & JSON dumps.",
  ].join("\n");

  return {
    sanitizedText: out,
    countsByType,
    totalReplacements,
    markdownSummary,
  };
}
