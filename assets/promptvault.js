/**
 * PromptVault & Agent Rules Studio — Client-Side Engine (Web App #12)
 * Zero backend, zero telemetry, shared FNV-1a Pro license verification.
 */

import { validateLicenseKeyFormat } from "./checkout.js";

export const FREE_BATCH_CSV_LIMIT = 5;
export const PRO_BATCH_CSV_LIMIT = 250;

export const PROMPTVAULT_BLUEPRINTS = Object.freeze([
  {
    slug: "strict-fullstack-architect",
    title: "Zero-Regression Full-Stack Feature Architect",
    category: "Vibe-Coding & Architecture",
    template:
      "You are a Principal Engineer working on {{project_name}} ({{tech_stack}}).\nImplement: {{feature_goal}}\nRules:\n1. Read existing modules first and preserve public interfaces.\n2. Guard all trust boundaries (SQLi, XSS, SSRF, path traversal).\n3. Include deterministic automated tests covering happy path + edge cases.",
  },
  {
    slug: "smart-contract-audit",
    title: "EVM & Solana Token-2022 Security Audit Prompt",
    category: "Security & Code Audit",
    template:
      "Audit {{contract_name}} on {{chain}}:\n\n{{contract_code}}\n\nCheck reentrancy, EIP-1967 proxy collisions, Token-2022 permanentDelegate/TransferHook traps, rounding direction, and access-control bypasses. Return PoC steps + minimal fix diff.",
  },
  {
    slug: "viral-shorts-hook-script",
    title: "9:16 Shorts / Reels / TikTok 3-Sec Hook & .SRT Script",
    category: "Creator Media",
    template:
      "Write a {{duration_seconds}}s vertical 9:16 script on {{topic}} for {{audience}}.\n1. Give 3 pattern-interrupt hooks (<=9 words).\n2. Calibrate spoken lines to 150 WPM.\n3. Output pipe-separated captions (`Hook | Scene 2 | Scene 3 | CTA`) ready for AutoShorts Studio .SRT.",
  },
  {
    slug: "b2b-cold-email-signal",
    title: "Plain-Text B2B Cold Email from Website Pain Signal",
    category: "B2B Lead-Gen",
    template:
      "Write a <80-word plain-text email to {{contact_name}} at {{company_name}} ({{website_url}}).\nObserved gap: {{observed_pain_point}}\nOffer: {{our_offer}} achieving {{quantified_outcome}}.\nUse a 3-word lowercase subject line and a 1-sentence low-friction CTA.",
  },
  {
    slug: "milestone-sow-contract",
    title: "Freelance Milestone SOW & Revision Guardrail",
    category: "Freelance & Agency",
    template:
      "Draft a Statement of Work between {{freelancer_name}} and {{client_name}} for {{project_title}} (Total: {{total_budget}}).\nInclude scope boundaries, 3 milestone splits (40/30/30), {{revision_limit}} revision rounds, and IP transfer upon settlement.",
  },
  {
    slug: "gumroad-whop-listing",
    title: "High-Converting Gumroad / Whop / Payhip Listing Copy",
    category: "Product Launch",
    template:
      "Write marketplace listing copy for {{product_name}} ({{price_usd}}) targeting {{buyer_persona}}.\nCore problem solved: {{pain_point}}\nFeatures: {{feature_list}}\nInclude 60-char SEO title, scannable bullets, Free vs Pro table, and FAQ.",
  },
]);

const VAR_REGEX = /\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g;

const SECRET_RULES = [
  ["OPENAI_KEY", /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g],
  ["ANTHROPIC_KEY", /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g],
  ["GITHUB_TOKEN", /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b/g],
  ["AWS_ACCESS_KEY", /\bAKIA[0-9A-Z]{16}\b/g],
  ["PRIVATE_HEX_KEY", /\b0x[0-9a-fA-F]{64}\b/g],
];

export function extractPromptVariables(template) {
  const seen = new Set();
  const out = [];
  const text = String(template || "");
  for (const m of text.matchAll(VAR_REGEX)) {
    if (!seen.has(m[1])) {
      seen.add(m[1]);
      out.push(m[1]);
    }
  }
  return out;
}

export function redactPromptSecrets(text) {
  let sanitized = String(text || "");
  const findings = [];
  for (const [label, regex] of SECRET_RULES) {
    const matches = [...sanitized.matchAll(regex)];
    if (matches.length > 0) {
      findings.push(`${label} (${matches.length})`);
      sanitized = sanitized.replace(regex, `[REDACTED_${label}]`);
    }
  }
  return { sanitized, findings };
}

export function compilePromptTemplate(template, values = {}, redact = true) {
  const missing = [];
  const rendered = String(template || "").replace(VAR_REGEX, (_full, key) => {
    const val = values && values[key] !== undefined ? String(values[key]).trim() : "";
    if (!val) {
      if (!missing.includes(key)) missing.push(key);
      return `{{${key}}}`;
    }
    return val;
  });
  const sec = redact ? redactPromptSecrets(rendered) : { sanitized: rendered, findings: [] };
  return {
    compiled: sec.sanitized,
    missingVariables: missing,
    secretFindings: sec.findings,
    estimatedInputTokens: rendered.trim() ? Math.max(1, Math.ceil(sec.sanitized.length / 4)) : 0,
  };
}

export function parseSimpleCsvRows(csvText) {
  const lines = String(csvText || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length < 2) return [];
  const headers = lines[0].split(",").map((h) => h.trim());
  return lines.slice(1).map((line) => {
    const cells = line.split(",");
    const obj = {};
    headers.forEach((h, idx) => {
      if (h) obj[h] = (cells[idx] || "").trim();
    });
    return obj;
  });
}

export function runPromptBatchMatrix(template, csvText, licenseKey = "") {
  const rows = parseSimpleCsvRows(csvText);
  const upper = String(licenseKey || "").trim().toUpperCase();
  const isPro =
    validateLicenseKeyFormat(upper) &&
    (upper.startsWith("FS-PRO-PV-") || upper.startsWith("FS-PRO-BUNDLE-"));
  const cap = isPro ? PRO_BATCH_CSV_LIMIT : FREE_BATCH_CSV_LIMIT;
  const sliced = rows.slice(0, cap);
  return {
    isPro,
    totalRows: rows.length,
    exportedCount: sliced.length,
    truncated: rows.length > cap,
    limit: cap,
    items: sliced.map((vars, idx) => ({
      row: idx + 1,
      ...compilePromptTemplate(template, vars, true),
    })),
  };
}

export function buildIdeRulesBundle(projectName, techStack, testCmd) {
  const proj = String(projectName || "Project").trim();
  const stack = String(techStack || "TypeScript, Python").trim();
  const cmd = String(testCmd || "npm test").trim();
  const content = `# Engineering & AI Agent Guardrails — ${proj}\n\n- **Stack**: ${stack}\n- **Mandatory Verification**: \`${cmd}\`\n\n## Rules\n- Never hardcode secrets, API keys, or private keys.\n- Read target files before editing and preserve public interfaces.\n- Validate untrusted inputs and add deterministic unit tests for every fix.\n`;
  return {
    ".cursorrules": content,
    "CLAUDE.md": content,
    "AGENTS.md": content,
  };
}
