import { validateLicenseKeyFormat } from "./checkout.js";

export function isLogGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-LF-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const CRLF_STRING_LOG_RE = /(?:\b(?:console\.(?:log|warn|error|info)|logger\.(?:info|warn|error|debug)|logging\.(?:info|warning|error))\s*\(\s*(?:`|f['"])[^'"`]*?(?:\$\{req\.|\{req))/i;
const RAW_HEADERS_OR_BODY_LOG_RE = /(?:\b(?:console|logger|log)\.(?:log|info|warn|error|debug)\s*\([^)]*\b(?:req\.headers|req\.body|request\.headers|process\.env)\b)/i;
const STACK_TRACE_RESPONSE_RE = /(?:res(?:\.status\s*\(\s*\d+\s*\))?\.(?:json|send)\s*\([^)]*\b(?:err\.stack|error\.stack|traceback\.format_exc)\b)/i;

export function buildHardenedLogBlueprintBrowser() {
  return `// Hardened Structured Pino Redacted Logger + Control/ANSI Scrubber + Opaque Correlation Error ID
import crypto from "node:crypto";
import pino from "pino";

const CONTROL_AND_ANSI_RE = /[\\u0000-\\u001F\\u007F-\\u009F]|\\u001b\\[[0-9;]*[A-Za-z]/g;

export function sanitizeLogField(value, maxLen = 160) {
  return String(value ?? "").replace(CONTROL_AND_ANSI_RE, "_").slice(0, maxLen);
}

export const auditLogger = pino({
  redact: {
    paths: [
      "req.headers.authorization",
      "req.headers.cookie",
      "req.headers['x-api-key']",
      "body.password",
      "body.token",
      "body.clientSecret",
    ],
    censor: "[REDACTED]",
  },
});

export function handleApiErrorSafely(err, res) {
  const errorId = crypto.randomUUID();
  auditLogger.error({ errorId, errName: err.name }, "Internal request failure");
  return res.status(500).json({ error: "INTERNAL_SERVER_ERROR", errorId });
}`;
}

export function auditLogCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (CRLF_STRING_LOG_RE.test(active) && !active.includes("CONTROL_AND_ANSI_RE") && !active.includes("sanitizeLogField")) {
    findings.push({
      ruleId: "LF_CRLF_NEWLINE_LOG_FORGING_INJECTION",
      severity: "high",
      title: "Raw `req.body` / `req.query` / `req.headers` interpolated into text log line without stripping `\\r\\n` — forges fake audit entries (CWE-117)!",
      remediation: "Emit structured JSON logs (`pino`/`structlog`) and strip control characters `[\\u0000-\\u001F\\u007F-\\u009F]`.",
    });
  }

  if (RAW_HEADERS_OR_BODY_LOG_RE.test(active) && !active.includes("redact:")) {
    findings.push({
      ruleId: "LF_FULL_HEADERS_OR_BODY_SECRET_LOGGED",
      severity: "critical",
      title: "Full `req.headers`, `req.body`, or `process.env` logged without field redaction — leaks `Authorization: Bearer`, session cookies & passwords into SIEM (CWE-532)!",
      remediation: "Configure logger `redact.paths` (`req.headers.authorization`, `req.headers.cookie`, `body.password`) and log only safe allowlisted metadata.",
    });
  }

  if (CRLF_STRING_LOG_RE.test(active) && !active.toLowerCase().includes("u001b") && !active.toLowerCase().includes("x1b")) {
    findings.push({
      ruleId: "LF_ANSI_ESCAPE_SEQUENCE_TERMINAL_INJECTION",
      severity: "high",
      title: "Untrusted HTTP strings written to stdout/stderr without scrubbing `\\x1b[` ANSI / OSC-52 terminal escape sequences (`CVE-2024-36858`)!",
      remediation: "Scrub C0/C1 control characters and `\\u001b\\[[0-9;]*[A-Za-z]` sequences before writing untrusted fields.",
    });
  }

  if (STACK_TRACE_RESPONSE_RE.test(active)) {
    findings.push({
      ruleId: "LF_DEBUG_STACK_TRACE_LEAKED_IN_ERROR_RESPONSE",
      severity: "critical",
      title: "`err.stack` / `traceback.format_exc()` returned directly in HTTP error JSON — leaks internal file paths, SQL queries & package versions (CWE-209)!",
      remediation: "Return an opaque `{ error: 'INTERNAL_SERVER_ERROR', errorId }` to clients and log stack traces server-side only.",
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
    hardenedLog: buildHardenedLogBlueprintBrowser(),
  };
}
