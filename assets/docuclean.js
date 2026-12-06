/**
 * DocuClean & Client Report Studio — Client-Side Engine (Web App #14)
 * Pure Markdown-to-A4 Client HTML renderer, TOC builder & API key redactor.
 */

import { validateLicenseKeyFormat } from "./checkout.js";

const SECRET_PATTERNS = [
  ["OPENAI_KEY", /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g],
  ["ANTHROPIC_KEY", /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g],
  ["GITHUB_TOKEN", /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b/g],
  ["AWS_KEY", /\bAKIA[0-9A-Z]{16}\b/g],
  ["PRIVATE_HEX", /\b0x[0-9a-fA-F]{64}\b/g],
];

function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function slugifyHeading(text) {
  return (
    String(text || "")
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "") || "section"
  );
}

function formatInlineMd(text) {
  return escapeHtml(text)
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/\*([^*]+)\*/g, "<em>$1</em>");
}

export function sanitizeReportMarkdown(mdText) {
  let clean = String(mdText || "");
  const findings = [];
  for (const [label, regex] of SECRET_PATTERNS) {
    const matches = [...clean.matchAll(regex)];
    if (matches.length > 0) {
      findings.push(`${label} (${matches.length})`);
      clean = clean.replace(regex, `[REDACTED_${label}]`);
    }
  }
  return { clean, findings };
}

export function renderClientReportBody(mdText, options = {}) {
  const { clean, findings } = sanitizeReportMarkdown(mdText);
  const lines = clean.split(/\r?\n/);
  const toc = [];
  const blocks = [];
  let i = 0;

  while (i < lines.length) {
    const trimmed = lines[i].trim();
    if (!trimmed) {
      i += 1;
      continue;
    }
    if (trimmed.startsWith("```")) {
      i += 1;
      const code = [];
      while (i < lines.length && !lines[i].trim().startsWith("```")) {
        code.push(escapeHtml(lines[i]));
        i += 1;
      }
      i += 1;
      blocks.push(`<pre><code>${code.join("\n")}</code></pre>`);
      continue;
    }
    const hm = trimmed.match(/^(#{1,3})\s+(.+)$/);
    if (hm) {
      const level = hm[1].length;
      const title = hm[2].trim();
      const id = slugifyHeading(title);
      if (level >= 2) toc.push({ level, title, id });
      blocks.push(`<h${level} id="${id}">${formatInlineMd(title)}</h${level}>`);
      i += 1;
      continue;
    }
    if (trimmed.includes("|") && i + 1 < lines.length && /^\|?[\s:-]+\|[\s|:-]+$/.test(lines[i + 1].trim())) {
      const headers = trimmed.replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].trim().includes("|")) {
        rows.push(lines[i].trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim()));
        i += 1;
      }
      const th = headers.map((h) => `<th>${formatInlineMd(h)}</th>`).join("");
      const tr = rows.map((r) => `<tr>${r.map((c) => `<td>${formatInlineMd(c)}</td>`).join("")}</tr>`).join("");
      blocks.push(`<table><thead><tr>${th}</tr></thead><tbody>${tr}</tbody></table>`);
      continue;
    }
    if (trimmed.startsWith(">")) {
      blocks.push(`<blockquote>${formatInlineMd(trimmed.replace(/^>\s*/, ""))}</blockquote>`);
      i += 1;
      continue;
    }
    blocks.push(`<p>${formatInlineMd(trimmed)}</p>`);
    i += 1;
  }

  const key = String(options.licenseKey || "").trim().toUpperCase();
  const isPro =
    validateLicenseKeyFormat(key) &&
    (key.startsWith("FS-PRO-DC-") || key.startsWith("FS-PRO-BUNDLE-"));
  const footer =
    isPro && options.whiteLabel
      ? escapeHtml(options.agencyName || "Confidential Client Deliverable")
      : "Prepared with ForgeSuite DocuClean Studio";

  return {
    bodyHtml: blocks.join("\n"),
    toc,
    secretFindings: findings,
    isPro,
    footerText: footer,
  };
}
