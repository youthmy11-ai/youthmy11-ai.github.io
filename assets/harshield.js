/**
 * HarShield & Support Bundle Sanitizer — Client-Side Engine (Web App #19)
 * Scrubs Cookies, Set-Cookie, Authorization JWTs, OAuth tokens, passwords & API keys from .HAR / .LOG files locally
 */

import { validateLicenseKeyFormat } from "./checkout.js";

const SENSITIVE_HEADER_RE =
  /^(cookie|set-cookie|authorization|proxy-authorization|x-api-key|api-key|x-auth-token|x-csrf-token|x-xsrf-token|cf-access-jwt-assertion)$/i;
const SENSITIVE_KEY_RE =
  /(password|passwd|pwd|secret|token|access_token|refresh_token|id_token|api_key|apikey|client_secret|session_id|sessionid|code|otp|cvv|card_number)/i;

const SECRET_PATTERNS = [
  ["JWT_TOKEN", /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g],
  ["BEARER_TOKEN", /\bBearer\s+[A-Za-z0-9._~+/=-]{12,}\b/gi],
  ["OPENAI_KEY", /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g],
  ["ANTHROPIC_KEY", /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g],
  ["GITHUB_TOKEN", /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g],
  ["STRIPE_KEY", /\b(?:sk_live|rk_live|whsec)_[A-Za-z0-9]{16,}\b/g],
];

const EMAIL_RE = /\b([A-Za-z0-9])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;
const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;

export function scrubTextCredentials(text = "", maskPii = true, counts = {}) {
  let out = String(text || "");
  for (const [label, re] of SECRET_PATTERNS) {
    out = out.replace(re, () => {
      counts[label] = (counts[label] || 0) + 1;
      return `[REDACTED_${label}]`;
    });
  }
  if (maskPii) {
    out = out.replace(EMAIL_RE, (_m, p1, p2) => {
      counts.EMAIL_PII = (counts.EMAIL_PII || 0) + 1;
      return `${p1}***@${p2}`;
    });
    out = out.replace(IPV4_RE, () => {
      counts.IPV4_ADDR = (counts.IPV4_ADDR || 0) + 1;
      return "[REDACTED_IPV4]";
    });
  }
  return out;
}

function scrubJsonDeep(val, maskPii, counts) {
  if (Array.isArray(val)) return val.map((item) => scrubJsonDeep(item, maskPii, counts));
  if (val && typeof val === "object") {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      if (SENSITIVE_KEY_RE.test(k)) {
        out[k] = "[REDACTED_FIELD]";
        counts.JSON_SENSITIVE_FIELD = (counts.JSON_SENSITIVE_FIELD || 0) + 1;
      } else {
        out[k] = scrubJsonDeep(v, maskPii, counts);
      }
    }
    return out;
  }
  if (typeof val === "string") return scrubTextCredentials(val, maskPii, counts);
  return val;
}

function scrubUrlSecrets(rawUrl, counts) {
  try {
    const u = new URL(rawUrl);
    let touched = false;
    for (const key of [...u.searchParams.keys()]) {
      if (SENSITIVE_KEY_RE.test(key)) {
        u.searchParams.set(key, "REDACTED");
        counts.URL_QUERY_SECRET = (counts.URL_QUERY_SECRET || 0) + 1;
        touched = true;
      }
    }
    return touched ? u.toString() : rawUrl;
  } catch {
    return rawUrl;
  }
}

export function sanitizeHarOrLogInput(rawInput = "", { maskPii = true } = {}) {
  const src = String(rawInput || "").trim();
  if (!src) throw new Error("Input capture is empty.");

  const counts = {};
  let parsed = null;
  try {
    parsed = JSON.parse(src);
  } catch {
    parsed = null;
  }

  if (parsed && typeof parsed === "object" && parsed.log && Array.isArray(parsed.log.entries)) {
    const clone = structuredClone(parsed);
    for (const entry of clone.log.entries) {
      for (const side of ["request", "response"]) {
        const blk = entry?.[side];
        if (!blk || typeof blk !== "object") continue;

        if (side === "request" && typeof blk.url === "string") {
          blk.url = scrubUrlSecrets(blk.url, counts);
        }
        if (Array.isArray(blk.cookies)) {
          for (const ck of blk.cookies) {
            if (ck && typeof ck === "object" && "value" in ck) {
              ck.value = "[REDACTED_COOKIE]";
              counts.COOKIE_ARRAY = (counts.COOKIE_ARRAY || 0) + 1;
            }
          }
        }
        if (Array.isArray(blk.headers)) {
          for (const hdr of blk.headers) {
            if (!hdr || typeof hdr !== "object") continue;
            const hName = String(hdr.name || "").trim();
            if (SENSITIVE_HEADER_RE.test(hName)) {
              hdr.value = `[REDACTED_${hName.toUpperCase()}]`;
              counts.AUTH_OR_COOKIE_HEADER = (counts.AUTH_OR_COOKIE_HEADER || 0) + 1;
            } else if (typeof hdr.value === "string") {
              hdr.value = scrubTextCredentials(hdr.value, maskPii, counts);
            }
          }
        }
        if (Array.isArray(blk.queryString)) {
          for (const qp of blk.queryString) {
            if (qp && SENSITIVE_KEY_RE.test(String(qp.name || ""))) {
              qp.value = "[REDACTED_QUERY]";
              counts.URL_QUERY_SECRET = (counts.URL_QUERY_SECRET || 0) + 1;
            }
          }
        }
        if (side === "request" && blk.postData && typeof blk.postData === "object") {
          if (typeof blk.postData.text === "string" && blk.postData.text.trim()) {
            try {
              blk.postData.text = JSON.stringify(scrubJsonDeep(JSON.parse(blk.postData.text), maskPii, counts));
            } catch {
              blk.postData.text = scrubTextCredentials(blk.postData.text, maskPii, counts);
            }
          }
        }
        if (side === "response" && blk.content && typeof blk.content === "object") {
          if (typeof blk.content.text === "string" && blk.content.text.trim()) {
            try {
              blk.content.text = JSON.stringify(scrubJsonDeep(JSON.parse(blk.content.text), maskPii, counts));
            } catch {
              blk.content.text = scrubTextCredentials(blk.content.text, maskPii, counts);
            }
          }
        }
      }
    }
    const cleanText = JSON.stringify(clone, null, 2);
    const totalRedactions = Object.values(counts).reduce((a, b) => a + b, 0);
    return {
      mode: "har",
      entriesScanned: clone.log.entries.length,
      totalRedactions,
      breakdown: counts,
      sanitizedOutput: cleanText,
    };
  }

  const cleanLog = scrubTextCredentials(src, maskPii, counts);
  const totalRedactions = Object.values(counts).reduce((a, b) => a + b, 0);
  return {
    mode: "log",
    entriesScanned: src.split(/\r?\n/).length,
    totalRedactions,
    breakdown: counts,
    sanitizedOutput: cleanLog,
  };
}

export function isHarShieldPro(licenseKey = "") {
  const upper = String(licenseKey || "").trim().toUpperCase();
  return (
    validateLicenseKeyFormat(upper) &&
    (upper.startsWith("FS-PRO-HS-") || upper.startsWith("FS-PRO-BUNDLE-"))
  );
}
