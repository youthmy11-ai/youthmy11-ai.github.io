import { validateLicenseKeyFormat } from "./checkout.js";

export function isA11yGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-AY-") || upper.startsWith("FS-PRO-BUNDLE-");
}

function parseHexRgb(hex) {
  let c = String(hex || "").trim().replace(/^#/, "");
  if (c.length === 3) c = c.split("").map((ch) => ch + ch).join("");
  if (!/^[0-9a-fA-F]{6}$/.test(c)) throw new Error(`Invalid hex color: ${hex}`);
  return [parseInt(c.slice(0, 2), 16), parseInt(c.slice(2, 4), 16), parseInt(c.slice(4, 6), 16)];
}

export function computeContrastRatioBrowser(fgHex, bgHex) {
  const lum = (hex) => {
    const [r, g, b] = parseHexRgb(hex).map((v) => {
      const s = v / 255;
      return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const l1 = lum(fgHex);
  const l2 = lum(bgHex);
  const [hi, lo] = l1 >= l2 ? [l1, l2] : [l2, l1];
  return Math.round(((hi + 0.05) / (lo + 0.05)) * 100) / 100;
}

export function suggestAccessibleForegroundBrowser(fgHex, bgHex, minRatio = 4.5) {
  if (computeContrastRatioBrowser(fgHex, bgHex) >= minRatio) {
    return "#" + parseHexRgb(fgHex).map((x) => x.toString(16).toUpperCase().padStart(2, "0")).join("");
  }
  const [r, g, b] = parseHexRgb(fgHex);
  const bgDark = computeContrastRatioBrowser("#FFFFFF", bgHex) >= computeContrastRatioBrowser("#000000", bgHex);
  const dir = bgDark ? 1 : -1;
  for (let step = 1; step <= 255; step++) {
    const nr = Math.max(0, Math.min(255, r + dir * step));
    const ng = Math.max(0, Math.min(255, g + dir * step));
    const nb = Math.max(0, Math.min(255, b + dir * step));
    const cand = `#${nr.toString(16).toUpperCase().padStart(2, "0")}${ng.toString(16).toUpperCase().padStart(2, "0")}${nb.toString(16).toUpperCase().padStart(2, "0")}`;
    if (computeContrastRatioBrowser(cand, bgHex) >= minRatio) return cand;
  }
  return bgDark ? "#FFFFFF" : "#000000";
}

export function auditHtmlAccessibilityBrowser(rawHtml, fgHex = "#64748B", bgHex = "#0F172A") {
  const html = String(rawHtml || "");
  const findings = [];
  const contrastRatio = computeContrastRatioBrowser(fgHex, bgHex);
  const suggestedFg = suggestAccessibleForegroundBrowser(fgHex, bgHex, 4.5);

  if (contrastRatio < 4.5) {
    findings.push({
      severity: "CRITICAL",
      code: "WCAG_1_4_3_CONTRAST_AA_FAIL",
      detail: `Contrast ${contrastRatio}:1 (< 4.5:1 AA minimum). Nearest AA color: ${suggestedFg}.`,
    });
  }
  if (/<html\b/i.test(html) && !/<html\b[^>]*\blang\s*=\s*['"][a-zA-Z-]+['"]/i.test(html)) {
    findings.push({ severity: "HIGH", code: "WCAG_3_1_1_MISSING_HTML_LANG", detail: "<html> lacks a valid lang='...' attribute." });
  }
  for (const m of html.matchAll(/<img\b([^>]*)>/gi)) {
    if (!/\balt\s*=/i.test(m[1]) && !/aria-hidden\s*=\s*['"]true['"]/i.test(m[1])) {
      findings.push({ severity: "CRITICAL", code: "WCAG_1_1_1_IMG_MISSING_ALT", detail: "<img> element missing alt attribute." });
    }
  }
  if (/user-scalable\s*=\s*no|maximum-scale\s*=\s*1(?:\.0)?\b/i.test(html)) {
    findings.push({ severity: "CRITICAL", code: "WCAG_1_4_4_PINCH_ZOOM_DISABLED", detail: "Viewport meta disables 200% pinch-zoom." });
  }
  if (/\btabindex\s*=\s*['"]?[1-9]\d*/i.test(html)) {
    findings.push({ severity: "HIGH", code: "WCAG_2_4_3_POSITIVE_TABINDEX_TRAP", detail: "Positive tabindex > 0 breaks DOM focus order." });
  }
  if (/outline\s*:\s*(?:none|0)\b/i.test(html) && !/:focus-visible/i.test(html)) {
    findings.push({ severity: "HIGH", code: "WCAG_2_4_7_FOCUS_OUTLINE_REMOVED", detail: "CSS removes focus outline without :focus-visible." });
  }
  for (const bm of html.matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/gi)) {
    const inner = bm[2].replace(/<[^>]+>/g, "").trim();
    if (!inner && !/\baria-label(?:ledby)?\s*=/i.test(bm[1])) {
      findings.push({ severity: "CRITICAL", code: "WCAG_4_1_2_EMPTY_ICON_BUTTON", detail: "Empty/icon <button> lacks accessible name or aria-label." });
    }
  }

  const score = Math.max(0, 100 - findings.reduce((a, f) => a + (f.severity === "CRITICAL" ? 28 : 16), 0));
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";
  const markdownReport = [
    `# A11yGuard WCAG 2.2 & EU EAA Audit — Grade ${grade} (${score}/100)`,
    `- Contrast: ${contrastRatio}:1 (${contrastRatio >= 4.5 ? "AA PASS" : "AA FAIL"}) · Suggested AA Hex: ${suggestedFg}`,
    ...findings.map((f) => `- [${f.severity}] ${f.code}: ${f.detail}`),
  ].join("\n");

  return { score, grade, contrastRatio, suggestedFg, findings, markdownReport };
}
