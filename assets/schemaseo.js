/**
 * SchemaSEO & AI Citation (llms.txt) Auditor — Client-Side Engine (Web App #15)
 */

import { validateLicenseKeyFormat } from "./checkout.js";

export const AI_BOTS = Object.freeze([
  "GPTBot",
  "OAI-SearchBot",
  "ClaudeBot",
  "PerplexityBot",
  "Google-Extended",
]);

export function auditHtmlAndAiReadiness(htmlText = "", robotsText = "", llmsText = "") {
  const html = String(htmlText || "");
  const issues = [];
  const warnings = [];

  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? titleMatch[1].replace(/\s+/g, " ").trim() : "";
  if (!title) issues.push("Missing <title> tag.");
  else if (title.length < 20 || title.length > 75) warnings.push(`Title length (${title.length}) outside 20–75 chars.`);

  const descMatch =
    html.match(/<meta\s+[^>]*name=["']description["'][^>]*content=["']([^"']*)["']/i) ||
    html.match(/<meta\s+[^>]*content=["']([^"']*)["'][^>]*name=["']description["']/i);
  const desc = descMatch ? descMatch[1].trim() : "";
  if (!desc) issues.push("Missing meta description.");

  const canonMatch = html.match(/<link\s+[^>]*rel=["']canonical["'][^>]*href=["']([^"']+)["']/i);
  if (!canonMatch) issues.push("Missing canonical link.");

  const ldBlocks = [...html.matchAll(/<script\s+[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)];
  const schemaTypes = [];
  if (ldBlocks.length === 0) {
    issues.push("Missing Schema.org JSON-LD block.");
  } else {
    ldBlocks.forEach((m, i) => {
      try {
        const parsed = JSON.parse(m[1]);
        if (parsed?.["@type"]) schemaTypes.push(String(parsed["@type"]));
        if (Array.isArray(parsed?.["@graph"])) {
          parsed["@graph"].forEach((n) => {
            if (n?.["@type"]) schemaTypes.push(String(n["@type"]));
          });
        }
      } catch {
        issues.push(`Invalid JSON syntax in JSON-LD block #${i + 1}.`);
      }
    });
  }

  const blockedBots = [];
  let activeAgent = "";
  for (const raw of String(robotsText || "").split(/\r?\n/)) {
    const line = raw.split("#")[0].trim();
    const idx = line.indexOf(":");
    if (idx === -1) continue;
    const k = line.slice(0, idx).trim().toLowerCase();
    const v = line.slice(idx + 1).trim();
    if (k === "user-agent") activeAgent = v;
    if (k === "disallow" && v === "/") {
      for (const bot of AI_BOTS) {
        if (activeAgent.toLowerCase() === bot.toLowerCase()) blockedBots.push(bot);
      }
    }
  }
  if (blockedBots.length > 0) warnings.push(`robots.txt blocks AI crawlers: ${blockedBots.join(", ")}`);

  const llms = String(llmsText || "").trim();
  const llmsValid = llms.startsWith("# ") && /^>\s+.+/m.test(llms);
  if (llms && !llmsValid) warnings.push("llms.txt is missing # H1 header or > summary blockquote.");

  const score = Math.max(0, 100 - issues.length * 22 - warnings.length * 8);
  return {
    score,
    title,
    descriptionLength: desc.length,
    canonical: canonMatch ? canonMatch[1] : "",
    schemaTypes,
    blockedBots,
    llmsValid,
    issues,
    warnings,
  };
}

export function buildStarterLlmsPack(brandName, siteUrl, summary) {
  const base = String(siteUrl || "https://example.com").replace(/\/+$/, "");
  const name = String(brandName || "My Product").trim();
  const sum = String(summary || "Fast developer & creator software.").trim();
  return {
    llmsTxt: `# ${name}\n\n> ${sum}\n\n## Canonical Pages\n\n- [${name} Home](${base}/): ${sum}\n`,
    robotsTxt: `User-agent: *\nAllow: /\nAllow: /llms.txt\n\nUser-agent: GPTBot\nAllow: /\n\nUser-agent: ClaudeBot\nAllow: /\n\nUser-agent: PerplexityBot\nAllow: /\n\nSitemap: ${base}/sitemap.xml\n`,
  };
}

export function isSchemaSeoPro(licenseKey = "") {
  const upper = String(licenseKey || "").trim().toUpperCase();
  return (
    validateLicenseKeyFormat(upper) &&
    (upper.startsWith("FS-PRO-SS-") || upper.startsWith("FS-PRO-BUNDLE-"))
  );
}
