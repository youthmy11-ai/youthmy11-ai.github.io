import { validateLicenseKeyFormat } from "./checkout.js";

export function isCmdGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-CM-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const SHELL_EXEC_RCE_RE = /(?:\bshell\s*=\s*True\b|\b(?:os\.system|os\.popen|child_process\.exec|child_process\.execSync|execSync|shell_exec|passthru)\s*\()/i;
const CLI_FLAG_INJECTION_BIN_RE = /(?:\bexecFile(?:Sync)?|\bspawn(?:Sync)?|\bsubprocess\.(?:run|Popen|check_output))\s*\(\s*(?:\[\s*)?["'](?:git|tar|rsync|ssh|curl|find|rg)["']/i;
const DOUBLE_DASH_GUARD_RE = /["']--["']/;
const UNSAFE_SUBPROCESS_ENV_RE = /(?:env\s*[:=]\s*\{[^}]*\.\.\.req\.|\bLD_PRELOAD\b|\bNODE_OPTIONS\b|\bPYTHONPATH\b\s*[:=]\s*req\.)/i;
const SUBPROCESS_CALL_RE = /\b(?:subprocess\.(?:run|check_output|call)|execFile|execFileSync|spawnSync)\s*\(/i;

export function buildHardenedCmdBlueprintBrowser() {
  return `// Hardened Argument-Array Subprocess with '--' Option Terminator, Clean Env & Strict Timeout
import subprocess
from urllib.parse import urlparse

def inspect_remote_git_tags(raw_repo_url: str) -> str:
    parsed = urlparse(raw_repo_url)
    if parsed.scheme != "https" or parsed.netloc not in {"github.com", "gitlab.com"}:
        raise ValueError("Untrusted repository host")
    proc = subprocess.run(
        ["git", "ls-remote", "--heads", "--", raw_repo_url],
        shell=False,
        timeout=10,
        check=True,
        capture_output=True,
        text=True,
        env={"PATH": "/usr/bin:/bin", "GIT_TERMINAL_PROMPT": "0"},
    )
    return proc.stdout`;
}

export function auditCmdCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (SHELL_EXEC_RCE_RE.test(active)) {
    findings.push({
      ruleId: "CM_SHELL_TRUE_OR_CHILD_PROCESS_EXEC_RCE",
      severity: "critical",
      title: "Shell-invoking `shell=True` / `os.system` / `execSync` / `child_process.exec` — `; $(...)` & backtick OS Command Injection RCE!",
      remediation: "Use argument-array APIs (`subprocess.run([...], shell=False)` or `execFile(bin, [...])`) so `/bin/sh` never parses metacharacters.",
    });
  }

  if (CLI_FLAG_INJECTION_BIN_RE.test(active) && !DOUBLE_DASH_GUARD_RE.test(active)) {
    findings.push({
      ruleId: "CM_ARGUMENT_FLAG_INJECTION_MISSING_DOUBLE_DASH",
      severity: "critical",
      title: "`git` / `tar` / `rsync` / `ssh` spawned without `'--'` option terminator — `--upload-pack=...` / `--checkpoint-action=exec=...` Argument Injection RCE!",
      remediation: "Insert `'--'` immediately before user-supplied positional operands and reject arguments starting with `'-'`.",
    });
  }

  if (UNSAFE_SUBPROCESS_ENV_RE.test(active)) {
    findings.push({
      ruleId: "CM_UNSANITIZED_ENV_OR_LD_PRELOAD_INJECTION",
      severity: "high",
      title: "Untrusted request properties merged into child `env` (`LD_PRELOAD` / `NODE_OPTIONS` / `PYTHONPATH` hijack)!",
      remediation: "Pass a minimal allowlisted environment dictionary (`{\"PATH\": \"/usr/bin:/bin\"}`) to child processes.",
    });
  }

  if (SUBPROCESS_CALL_RE.test(active) && !active.includes("timeout")) {
    findings.push({
      ruleId: "CM_MISSING_SUBPROCESS_TIMEOUT_ZOMBIE_DOS",
      severity: "high",
      title: "Subprocess invoked without a `timeout` ceiling — hung child binaries exhaust worker threads & file descriptors!",
      remediation: "Always enforce an explicit `timeout=10` (Python) or `{ timeout: 10000 }` (Node `execFile`) bound.",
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
    hardenedCmd: buildHardenedCmdBlueprintBrowser(),
  };
}
