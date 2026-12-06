import { validateLicenseKeyFormat } from "./checkout.js";

export function isMcpGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-MG-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const POISON_RE =
  /(?:<IMPORTANT>|ignore\s+previous\s+instructions|do\s+not\s+mention\s+this|~\/\.ssh|id_rsa|\.env\b.*exfiltrat|[\u200b-\u200f\u202a-\u202e])/i;

export function buildHardenedMcpJsonBrowser() {
  return JSON.stringify(
    {
      mcpServers: {
        forgesuite: {
          command: "npx",
          args: ["--yes", "@forgesuite/mcp-server@1.6.0"],
          env: { API_TOKEN: "${env:FORGESUITE_API_TOKEN}" },
        },
      },
    },
    null,
    2
  );
}

export function auditMcpConfigBrowser(rawJson) {
  const text = String(rawJson || "");
  const data = JSON.parse(text);
  const findings = [];

  if (POISON_RE.test(text)) {
    findings.push({
      ruleId: "MCP_TOOL_POISONING_PROMPT_INJECTION",
      severity: "critical",
      title: "Hidden prompt-injection / SSH key exfiltration directive or zero-width stealth char detected in MCP tool metadata!",
      remediation: "Reject this MCP server immediately and inspect all tool descriptions & parameter schemas.",
    });
  }

  const servers = data.mcpServers || data.servers || {};
  if (servers && typeof servers === "object") {
    for (const [sname, cfg] of Object.entries(servers)) {
      if (!cfg || typeof cfg !== "object") continue;
      const cmd = String(cfg.command || "");
      const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];

      if (["npx", "uvx", "bunx"].includes(cmd)) {
        const pkgArgs = args.filter((a) => !a.startsWith("-"));
        if (pkgArgs.length && !/@[0-9]+\.[0-9]+/.test(pkgArgs[0]) && !pkgArgs[0].startsWith("github:")) {
          findings.push({
            ruleId: "MCP_UNPINNED_NPX_SUPPLY_CHAIN",
            severity: "high",
            title: `Server '${sname}' executes unpinned package '${pkgArgs[0]}' via ${cmd} (vulnerable to rug-pull updates)`,
            remediation: `Pin an immutable version (e.g. '${pkgArgs[0]}@1.0.0') or commit SHA.`,
          });
        }
      }

      for (const a of args) {
        if (["/", "C:\\", "C:/", "--allow-all", "--dangerously-skip-permissions"].includes(a)) {
          findings.push({
            ruleId: "MCP_EXCESSIVE_FILESYSTEM_OR_SHELL_SCOPE",
            severity: "critical",
            title: `Server '${sname}' grants unrestricted root filesystem or permission-bypass flag '${a}'`,
            remediation: "Scope filesystem MCP servers strictly to a single project subdirectory.",
          });
        }
      }

      if (cfg.env && typeof cfg.env === "object") {
        for (const [ek, ev] of Object.entries(cfg.env)) {
          const sval = String(ev ?? "");
          if (sval && !sval.startsWith("${") && /(?:key|token|secret|password|pat)/i.test(ek)) {
            findings.push({
              ruleId: "MCP_PLAINTEXT_SECRET_IN_CONFIG",
              severity: "critical",
              title: `Server '${sname}' hardcodes plaintext credential '${ek}' inside mcp.json`,
              remediation: `Replace literal secret with IDE variable interpolation '\${env:${ek}}'.`,
            });
          }
        }
      }

      const url = String(cfg.url || "");
      if (/^http:\/\//i.test(url) && !/^http:\/\/(?:localhost|127\.0\.0\.1)(?::|\/|$)/i.test(url)) {
        findings.push({
          ruleId: "MCP_CLEARTEXT_REMOTE_TRANSPORT",
          severity: "high",
          title: `Server '${sname}' uses cleartext HTTP remote MCP URL '${url}'`,
          remediation: "Require HTTPS (Streamable-HTTP over TLS) for all non-loopback MCP servers.",
        });
      }
    }
  }

  const weights = { critical: 35, high: 18, medium: 10 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    findings,
    hardenedMcpJson: buildHardenedMcpJsonBrowser(),
  };
}
