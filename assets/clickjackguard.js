import { validateLicenseKeyFormat } from "./checkout.js";

export function isClickjackGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-CJ-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const SANDBOX_ESCAPE_RE = /sandbox\s*=\s*['"`](?=[^'"`]*\ballow-scripts\b)(?=[^'"`]*\ballow-same-origin\b)[^'"`]*['"`]/i;
const WILDCARD_ANCESTORS_OR_ALLOW_FROM_RE = /(?:frame-ancestors\s+(?:\*|https?:|http:)|X-Frame-Options['"`\s:=,]+ALLOW-FROM\b)/i;
const DISABLED_FRAMEGUARD_RE = /(?:frameguard\s*:\s*false|xFrameOptions\s*:\s*false)/i;
const WILDCARD_IFRAME_ALLOW_RE = /allow\s*=\s*['"`][^'"`]*(?:clipboard-read|clipboard-write|camera|microphone|geolocation|payment|usb)\s*\*/i;

export function buildHardenedClickjackBlueprintBrowser() {
  return `// Hardened Anti-Clickjacking Headers + Opaque-Origin Sandboxed Preview Iframe
export function applyAntiFramingHeaders(res) {
  res.setHeader("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'self';");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), payment=(), clipboard-read=()");
}

export function SafePluginPreview({ previewDocHtml }) {
  return (
    <iframe
      srcDoc={previewDocHtml}
      sandbox="allow-scripts"
      referrerPolicy="no-referrer"
      allow="fullscreen 'none'"
    />
  );
}`;
}

export function auditClickjackCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (SANDBOX_ESCAPE_RE.test(active)) {
    findings.push({
      ruleId: "CJ_IFRAME_SANDBOX_ESCAPE_SCRIPTS_AND_SAME_ORIGIN",
      severity: "critical",
      title: "Iframe combines `allow-scripts` + `allow-same-origin` — embedded content can delete its own `sandbox` attribute from `window.frameElement` and steal same-origin cookies!",
      remediation: "Never combine `allow-scripts` and `allow-same-origin` on untrusted widgets; omit `allow-same-origin` or serve from a separate cookie-less sandbox domain.",
    });
  }

  if (WILDCARD_ANCESTORS_OR_ALLOW_FROM_RE.test(active)) {
    findings.push({
      ruleId: "CJ_WILDCARD_FRAME_ANCESTORS_OR_ALLOW_FROM_DEPRECATED",
      severity: "critical",
      title: "Wildcard `frame-ancestors *` / `https:` or deprecated `X-Frame-Options: ALLOW-FROM` — ignored by modern Chromium/Firefox/Safari, leaving OAuth & payment routes frameable!",
      remediation: "Enforce explicit `Content-Security-Policy: frame-ancestors 'none'` (or pinned HTTPS origins) alongside `X-Frame-Options: DENY`.",
    });
  }

  if (DISABLED_FRAMEGUARD_RE.test(active)) {
    findings.push({
      ruleId: "CJ_FRAMEGUARD_EXPLICITLY_DISABLED_ON_APP",
      severity: "high",
      title: "Anti-clickjacking middleware explicitly disabled (`frameguard: false` / `xFrameOptions: false`) across authenticated routes!",
      remediation: "Keep `X-Frame-Options: DENY` and `frame-ancestors 'none'` active by default and scope framing exceptions strictly to public embed endpoints.",
    });
  }

  if (WILDCARD_IFRAME_ALLOW_RE.test(active)) {
    findings.push({
      ruleId: "CJ_UNRESTRICTED_IFRAME_PERMISSION_DELEGATION",
      severity: "medium",
      title: "Iframe delegates sensitive browser capabilities (`clipboard-read *` / `camera *` / `payment *`) via `*` wildcard!",
      remediation: "Lock response `Permissions-Policy` headers to `()` and pin `allow=` directives to `'none'` or exact verified origins.",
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
    hardenedClickjack: buildHardenedClickjackBlueprintBrowser(),
  };
}
