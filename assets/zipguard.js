import { validateLicenseKeyFormat } from "./checkout.js";

export function isZipGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-ZP-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const RAW_EXTRACTALL_RE = /(?:\.extractall\s*\((?![^)]*filter\s*=\s*['"]data['"])|\.extractAllTo\s*\(|\btar\.x\s*\(\s*\{(?![^}]*filter\s*:))/i;
const ARCHIVE_OPEN_RE = /(?:\bzipfile\.ZipFile\b|\btarfile\.open\b|\bnew\s+AdmZip\b|\byauzl\.open\b|\bunzipper\.Open\b)/i;

export function buildHardenedZipBlueprintBrowser() {
  return `# Hardened Streaming Member-by-Member Extractor: Symlink Rejection + 128MB Quota + Canonical realpath Guard
import os
import shutil
import zipfile
from pathlib import Path

MAX_ARCHIVE_ENTRIES = 500
MAX_UNCOMPRESSED_BYTES = 128 * 1024 * 1024
S_IFMT = 0o170000
S_IFLNK = 0o120000

def extract_zip_safely(zip_path: str, dest_dir: str) -> list[str]:
    base_real = Path(dest_dir).resolve(strict=True)
    total_bytes = 0
    extracted: list[str] = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_ENTRIES:
            raise ValueError("ARCHIVE_ENTRY_COUNT_EXCEEDED")
        for info in infos:
            name = info.filename.replace("\\\\", "/")
            if name.startswith("/") or ":" in name or ".." in name.split("/"):
                raise ValueError("ARCHIVE_MEMBER_TRAVERSAL_BLOCKED")
            mode = (info.external_attr >> 16) & S_IFMT
            if mode == S_IFLNK:
                raise ValueError("ARCHIVE_SYMLINK_MEMBER_BLOCKED")
            if info.is_dir():
                continue
            total_bytes += info.file_size
            if total_bytes > MAX_UNCOMPRESSED_BYTES:
                raise ValueError("ZIP_BOMB_UNCOMPRESSED_QUOTA_EXCEEDED")
            out_path = (base_real / name).resolve()
            if not str(out_path).startswith(str(base_real) + os.sep):
                raise ValueError("ZIP_SLIP_CONTAINMENT_VIOLATION")
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(out_path, "wb") as dst:
                shutil.copyfileobj(src, dst, length=65536)
            extracted.append(str(out_path))
    return extracted`;
}

export function auditZipCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (RAW_EXTRACTALL_RE.test(active)) {
    findings.push({
      ruleId: "ZP_ZIP_TAR_EXTRACTION_MISSING_MEMBER_CONTAINMENT",
      severity: "critical",
      title: "`extractall()` / `extractAllTo()` / `tar.x()` invoked without per-member canonical path containment (`filter='data'`) — `../../` overwrites host code (CVE-2018-1002200 Zip-Slip RCE)!",
      remediation: "Iterate archive members individually, reject `..`/leading slashes, and verify `out_path.startswith(base_real + os.sep)` (or pass `filter='data'` for Python 3.12+ tarfile).",
    });
  }

  if (
    ARCHIVE_OPEN_RE.test(active) &&
    !active.includes("S_IFLNK") &&
    !active.includes("issym") &&
    !active.includes("filter='data'") &&
    !active.includes('filter="data"')
  ) {
    findings.push({
      ruleId: "ZP_ARCHIVE_SYMLINK_OR_HARDLINK_ESCAPE",
      severity: "critical",
      title: "Archive opened without rejecting symlink/hardlink members (`S_IFLNK` / `issym()` / `islnk()`) — two-stage archives symlink `out -> /etc` then write `/etc/cron.d/pwn`!",
      remediation: "Reject entries where `(info.external_attr >> 16) & 0o170000 == 0o120000` (ZIP) or `member.issym() or member.islnk()` (TAR).",
    });
  }

  if (
    ARCHIVE_OPEN_RE.test(active) &&
    !active.includes("MAX_UNCOMPRESSED_BYTES") &&
    !active.includes("uncompressedSize") &&
    !active.includes("file_size")
  ) {
    findings.push({
      ruleId: "ZP_UNBOUNDED_UNCOMPRESSED_SIZE_OR_ENTRY_BOMB",
      severity: "high",
      title: "Archive extracted without cumulative uncompressed byte & entry-count caps — `42.zip` (`42 KB` -> `4.5 PB`) exhausts worker disk & RAM!",
      remediation: "Enforce `MAX_ARCHIVE_ENTRIES` (`<= 500`) and cumulative `total_bytes <= MAX_UNCOMPRESSED_BYTES` (`128 MB`) while streaming.",
    });
  }

  if (
    ARCHIVE_OPEN_RE.test(active) &&
    !active.includes('startswith("/")') &&
    !active.includes("startswith('/')") &&
    !active.includes("filter='data'") &&
    !active.includes('filter="data"')
  ) {
    findings.push({
      ruleId: "ZP_LEADING_SLASH_OR_DRIVE_LETTER_MEMBER_NAME",
      severity: "high",
      title: "Archive member names not checked for leading `/` or Windows `C:` drive prefixes before path join!",
      remediation: "Normalize `\\` to `/` and reject member names with `name.startswith('/')`, `':' in name`, or `'..' in name.split('/')`.",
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
    hardenedZip: buildHardenedZipBlueprintBrowser(),
  };
}
