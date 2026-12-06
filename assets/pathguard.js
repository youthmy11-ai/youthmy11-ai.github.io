import { validateLicenseKeyFormat } from "./checkout.js";

export function isPathGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-PT-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const UNSAFE_FILE_SINK_RE = /(?:\b(?:sendFile|download|readFile|readFileSync|createReadStream)\s*\(\s*path\.join\s*\(|Path\s*\([^)]+\)\s*\/\s*(?!['"`])[a-zA-Z_]\w*)/i;
const SIBLING_STARTSWITH_BYPASS_RE = /\.startsWith\s*\(\s*(?!baseWithSep\b)[A-Za-z_][A-Za-z0-9_]*\s*\)/i;
const RESOLVE_WITHOUT_REALPATH_RE = /(?:\bpath\.resolve\s*\(|\bos\.path\.abspath\s*\()/i;
const DOUBLE_DECODE_OR_RAW_QUERY_RE = /(?:decodeURIComponent\s*\(\s*(?:String\s*\(\s*)?req\.(?:query|params|path|url))/i;

export function buildHardenedPathBlueprintBrowser() {
  return `// Hardened Strict Filename Regex + fs.realpath Containment With Trailing path.sep + File-Descriptor Read
import fs from "node:fs/promises";
import path from "node:path";

const BASE_REPORTS_REAL = "/srv/app/reports";
const SAFE_BASENAME_RE = /^[a-zA-Z0-9._-]{1,120}\\.pdf$/;

export async function readTenantReportSafely(requestedName) {
  if (!SAFE_BASENAME_RE.test(requestedName) || requestedName.includes("..")) {
    throw new Error("INVALID_REPORT_FILENAME");
  }
  const baseReal = await fs.realpath(BASE_REPORTS_REAL);
  const targetReal = await fs.realpath(path.resolve(baseReal, requestedName));
  const baseWithSep = baseReal.endsWith(path.sep) ? baseReal : baseReal + path.sep;
  if (!targetReal.startsWith(baseWithSep)) {
    throw new Error("PATH_TRAVERSAL_OR_SYMLINK_ESCAPE_BLOCKED");
  }
  return fs.readFile(targetReal);
}`;
}

export function auditPathCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (UNSAFE_FILE_SINK_RE.test(active)) {
    findings.push({
      ruleId: "PT_UNANCHORED_PATH_JOIN_OR_PATHLIB_ROOT_RESET",
      severity: "critical",
      title: "User path passed to `path.join()` file sink or Python `Path(base) / user_file` — `../../.env` or leading `/etc/passwd` escapes base directory (CWE-22 LFI)!",
      remediation: "Validate strict `[a-zA-Z0-9._-]` basenames and verify canonical `realpath` containment before opening files.",
    });
  }

  if (SIBLING_STARTSWITH_BYPASS_RE.test(active) && !active.includes("path.sep")) {
    findings.push({
      ruleId: "PT_SIBLING_PREFIX_BYPASS_MISSING_PATH_SEP",
      severity: "critical",
      title: "`target.startsWith(BASE_DIR)` checked without trailing `path.sep` — `/srv/app/reports-secrets/keys.json` bypasses prefix check!",
      remediation: "Append `path.sep` to `baseReal` (`targetReal.startsWith(baseReal + path.sep)`) or use Python `Path.is_relative_to(base_real)`.",
    });
  }

  if (RESOLVE_WITHOUT_REALPATH_RE.test(active) && !active.includes("realpath") && !active.includes("resolve(strict=True)")) {
    findings.push({
      ruleId: "PT_SYMLINK_ESCAPE_MISSING_REALPATH",
      severity: "high",
      title: "`path.resolve()` / `os.path.abspath()` normalizes `..` lexically without resolving symlinks — symlinks inside archive/tenant folders read `/etc/passwd`!",
      remediation: "Resolve canonical inode paths via `await fs.realpath(target)` (Node) or `Path.resolve(strict=True)` (Python) before prefix checks.",
    });
  }

  if (DOUBLE_DECODE_OR_RAW_QUERY_RE.test(active)) {
    findings.push({
      ruleId: "PT_MANUAL_URI_DOUBLE_DECODE_TRAVERSAL",
      severity: "high",
      title: "Manual `decodeURIComponent(req.query/params)` triggers double-URL-decoding (`%252e%252e%252f` -> `../`) after router decoding!",
      remediation: "Never double-decode framework-decoded params; enforce a strict allowlist regex (`SAFE_BASENAME_RE`) on filenames.",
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
    hardenedPath: buildHardenedPathBlueprintBrowser(),
  };
}
