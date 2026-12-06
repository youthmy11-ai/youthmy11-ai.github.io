import { validateLicenseKeyFormat } from "./checkout.js";

export function isDomGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-DM-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const RAW_DOM_HTML_SINK_RE = /(?:dangerouslySetInnerHTML|\bv-html\s*=|\[innerHTML\]\s*=|\.(?:innerHTML|outerHTML)\s*=|\bdocument\.write(?:ln)?\s*\()/i;
const WILDCARD_POSTMESSAGE_RE = /\.postMessage\s*\([^,]+,\s*['"`]\*['"`]\s*\)/i;
const MESSAGE_LISTENER_RE = /addEventListener\s*\(\s*['"`]message['"`]/i;
const ORIGIN_VERIFY_RE = /(?:ALLOWED_ORIGINS\.has\s*\(\s*(?:event|e|msg)\.origin\s*\)|(?:event|e|msg)\.origin\s*(?:===|!==))/i;
const UNSAFE_URL_SINK_RE = /(?:\b(?:href|src)\s*=\s*\{(?!toSafeHttpUrl\b)[^}]+\}|(?:location\.href|location\.assign|location\.replace)\s*=\s*(?!['"`](?:https?:\/\/|\/))|\bjavascript\s*:)/i;
const EVAL_OR_TABNABBING_RE = /(?:\beval\s*\(|\bnew\s+Function\s*\(|window\.open\s*\([^)]*['"`]_blank['"`]\s*\)|X-Frame-Options\s*:\s*ALLOWALL)/i;

export function buildHardenedDomBlueprintBrowser() {
  return `// Hardened DOMPurify + W3C Trusted Types + Strict postMessage Origin Allowlist + Safe https: URL Validator
import DOMPurify from "dompurify";

const ALLOWED_ORIGINS = new Set(["https://app.example.com", "https://checkout.example.com"]);
const SAFE_URL_PROTOCOLS = new Set(["https:", "http:"]);

const htmlPolicy = window.trustedTypes
  ? window.trustedTypes.createPolicy("forgesuite-clean-html", {
      createHTML: (dirty) => DOMPurify.sanitize(dirty, { USE_PROFILES: { html: true }, FORBID_TAGS: ["style", "svg", "math"] }),
    })
  : { createHTML: (dirty) => DOMPurify.sanitize(dirty, { USE_PROFILES: { html: true } }) };

export function toSafeHttpUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl, window.location.origin);
    return SAFE_URL_PROTOCOLS.has(parsed.protocol) ? parsed.toString() : "about:blank";
  } catch {
    return "about:blank";
  }
}

export function attachSafeMessageBridge(expectedTargetOrigin, onVerifiedPayload) {
  if (!ALLOWED_ORIGINS.has(expectedTargetOrigin)) throw new Error("Untrusted postMessage targetOrigin");
  window.addEventListener("message", (event) => {
    if (!ALLOWED_ORIGINS.has(event.origin)) return;
    onVerifiedPayload(event.data);
  });
}

// HTTP Header: Content-Security-Policy: default-src 'self'; require-trusted-types-for 'script'; frame-ancestors 'none';
export function renderSafePreview(targetEl, untrustedBio) {
  targetEl.textContent = "";
  targetEl.insertAdjacentHTML("afterbegin", String(htmlPolicy.createHTML(untrustedBio)));
}`;
}

export function auditDomCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (RAW_DOM_HTML_SINK_RE.test(active) && !active.includes("DOMPurify.sanitize")) {
    findings.push({
      ruleId: "DM_RAW_HTML_DOM_SINK_XSS",
      severity: "critical",
      title: "Unsanitized HTML sink (`dangerouslySetInnerHTML` / `.innerHTML =` / `v-html` / `document.write`) — immediate client-side DOM XSS & session hijack!",
      remediation: "Sanitize untrusted markup with `DOMPurify.sanitize(..., { USE_PROFILES: { html: true } })` wrapped in a W3C `trustedTypes.createPolicy` policy.",
    });
  }

  const hasMsgListenerWithoutOrigin = MESSAGE_LISTENER_RE.test(active) && !ORIGIN_VERIFY_RE.test(active);
  if (WILDCARD_POSTMESSAGE_RE.test(active) || hasMsgListenerWithoutOrigin) {
    findings.push({
      ruleId: "DM_UNVERIFIED_POSTMESSAGE_ORIGIN_OR_WILDCARD",
      severity: "critical",
      title: "Cross-window `postMessage(..., '*')` wildcard target or `message` listener missing `event.origin` allowlist check — leaks tokens & executes cross-origin commands!",
      remediation: "Verify `ALLOWED_ORIGINS.has(event.origin)` inside every `message` listener and specify an exact `https://` `targetOrigin` on `postMessage`.",
    });
  }

  if (UNSAFE_URL_SINK_RE.test(active) && !active.includes("SAFE_URL_PROTOCOLS")) {
    findings.push({
      ruleId: "DM_JAVASCRIPT_OR_UNVALIDATED_URL_SCHEME_SINK",
      severity: "high",
      title: "Unvalidated dynamic URL bound to `href={...}` / `src={...}` / `location.href` — `javascript:alert(document.domain)` payloads execute arbitrary JS on click!",
      remediation: "Parse candidate URLs with `new URL(raw, location.origin)` and enforce `SAFE_URL_PROTOCOLS.has(parsed.protocol)` (`https:` / `http:` only).",
    });
  }

  if (EVAL_OR_TABNABBING_RE.test(active)) {
    findings.push({
      ruleId: "DM_EVAL_OR_REVERSE_TABNABBING_CLICKJACKING",
      severity: "high",
      title: "Client-side `eval()` / `new Function()` execution sink or `window.open(..., '_blank')` without `noopener,noreferrer` & `frame-ancestors 'none'`!",
      remediation: "Replace `eval` with `JSON.parse`, pass `'noopener,noreferrer'` to `window.open`, and send `Content-Security-Policy: frame-ancestors 'none'`.",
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
    hardenedDom: buildHardenedDomBlueprintBrowser(),
  };
}
