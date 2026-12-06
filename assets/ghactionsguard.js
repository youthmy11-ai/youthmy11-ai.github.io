import { validateLicenseKeyFormat } from "./checkout.js";

export function isGhActionsGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-GH-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const UNTRUSTED_EXPR_RE =
  /\$\{\{\s*(github\.head_ref|github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|pages|commits)[^}]*?)\s*\}\}/g;

export function hardenWorkflowYamlBrowser(rawYaml) {
  let out = String(rawYaml || "").replace(/^\s*permissions\s*:\s*write-all\b/gim, "permissions:\n  contents: read");
  if (!/^\s*permissions\s*:/m.test(out)) {
    out = `permissions:\n  contents: read\n\n${out.trimStart()}`;
  }
  const lines = out.split(/\r?\n/);
  const rewritten = [];
  for (const ln of lines) {
    const m = ln.match(/^(\s*(?:-\s*)?)run\s*:\s*(.+)$/);
    if (m && UNTRUSTED_EXPR_RE.test(m[2])) {
      UNTRUSTED_EXPR_RE.lastIndex = 0;
      const indent = (ln.match(/^(\s*)/) || ["", ""])[1];
      const pairs = [];
      const safeCmd = m[2].replace(UNTRUSTED_EXPR_RE, (_, expr) => {
        const clean = expr.trim();
        const sv = "SAFE_" + clean.toUpperCase().replace(/[^A-Z0-9]+/g, "_").replace(/^_|_$/g, "").slice(-24);
        pairs.push([sv, clean]);
        return `"$${sv}"`;
      });
      if (ln.trimStart().startsWith("- ")) {
        rewritten.push(`${indent}- env:`);
        for (const [sv, clean] of pairs) rewritten.push(`${indent}    ${sv}: \${{ ${clean} }}`);
        rewritten.push(`${indent}  run: ${safeCmd}`);
        continue;
      }
    }
    UNTRUSTED_EXPR_RE.lastIndex = 0;
    rewritten.push(ln);
  }
  return rewritten.join("\n");
}

export function auditWorkflowYamlBrowser(rawYaml) {
  const text = String(rawYaml || "");
  const findings = [];

  if (/\bpull_request_target\b/.test(text) && /ref\s*:\s*.*?(?:github\.event\.pull_request\.head\.(?:sha|ref)|refs\/pull\/)/i.test(text)) {
    findings.push({
      severity: "CRITICAL",
      code: "GHA_PULL_REQUEST_TARGET_PWN_REQUEST",
      detail: "pull_request_target checks out untrusted fork code (Pwn Request RCE & secret exfiltration)!",
    });
  }

  if (/^\s*permissions\s*:\s*write-all\b/im.test(text)) {
    findings.push({
      severity: "CRITICAL",
      code: "GHA_PERMISSIONS_WRITE_ALL",
      detail: "Workflow grants broad 'permissions: write-all' to GITHUB_TOKEN!",
    });
  } else if (!/^\s*permissions\s*:/m.test(text)) {
    findings.push({
      severity: "MEDIUM",
      code: "GHA_MISSING_EXPLICIT_PERMISSIONS",
      detail: "Missing explicit least-privilege 'permissions: contents: read' block.",
    });
  }

  for (const m of text.matchAll(/^\s*(?:-\s*)?run\s*:\s*(?:\|[-+]?\s*\n((?:[ \t]+.*\n?)+)|(.+))$/gm)) {
    const body = m[1] || m[2] || "";
    for (const em of body.matchAll(UNTRUSTED_EXPR_RE)) {
      findings.push({
        severity: "CRITICAL",
        code: "GHA_SCRIPT_INJECTION_UNTRUSTED_CONTEXT",
        detail: `Untrusted expression '\${{ ${em[1].trim()} }}' interpolated directly into shell run: block!`,
      });
    }
    if (/\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b/i.test(body)) {
      findings.push({
        severity: "HIGH",
        code: "GHA_CURL_PIPE_SHELL_RCE",
        detail: "Unverified remote script piped directly into shell inside CI runner.",
      });
    }
  }

  const usesMatches = [...text.matchAll(/^\s*(?:-\s*)?uses\s*:\s*['"]?([^'"#\s]+)['"]?/gm)];
  for (const um of usesMatches) {
    const spec = um[1];
    if (spec.startsWith("./") || spec.startsWith("docker://") || !spec.includes("@")) continue;
    const idx = spec.lastIndexOf("@");
    const repo = spec.slice(0, idx);
    const ref = spec.slice(idx + 1);
    const owner = repo.split("/")[0].toLowerCase();
    const isSha = /^[0-9a-fA-F]{40}$/.test(ref);
    if (["main", "master", "head", "latest"].includes(ref.toLowerCase())) {
      findings.push({
        severity: "CRITICAL",
        code: "GHA_MUTABLE_BRANCH_ACTION_REF",
        detail: `Action '${spec}' tracks mutable branch '${ref}' instead of 40-char commit SHA!`,
      });
    } else if (!isSha && owner !== "actions" && owner !== "github") {
      findings.push({
        severity: "HIGH",
        code: "GHA_UNPINNED_THIRD_PARTY_ACTION_TAG",
        detail: `Third-party action '${spec}' uses mutable tag '${ref}' (CVE-2025-30066 tag-hijack risk).`,
      });
    }
  }

  const penalty = findings.reduce(
    (acc, f) => acc + (f.severity === "CRITICAL" ? 35 : f.severity === "HIGH" ? 18 : 10),
    0
  );
  const securityScore = Math.max(0, 100 - penalty);
  const grade =
    securityScore >= 96 ? "A+" : securityScore >= 88 ? "A" : securityScore >= 75 ? "B" : securityScore >= 60 ? "C" : securityScore >= 40 ? "D" : "F";
  const hardenedYaml = hardenWorkflowYamlBrowser(text);
  const markdownReport = [
    `# GhActionsGuard CI/CD Supply-Chain Audit — Grade ${grade} (${securityScore}/100)`,
    `- Actions Referenced: ${usesMatches.length} · Findings: ${findings.length}`,
    ...findings.map((f) => `- [${f.severity}] ${f.code}: ${f.detail}`),
  ].join("\n");

  return { actionsCount: usesMatches.length, securityScore, grade, findings, hardenedYaml, markdownReport };
}
