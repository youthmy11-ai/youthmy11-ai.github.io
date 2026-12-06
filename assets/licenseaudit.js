import { validateLicenseKeyFormat } from "./checkout.js";

const PERMISSIVE_SET = new Set([
  "MIT",
  "MIT-0",
  "APACHE-2.0",
  "APACHE2",
  "BSD-2-CLAUSE",
  "BSD-3-CLAUSE",
  "BSD",
  "ISC",
  "0BSD",
  "UNLICENSE",
  "CC0-1.0",
  "CC-BY-4.0",
  "ZLIB",
  "BLUEOAK-1.0.0",
  "PYTHON-2.0",
  "PSF-2.0",
  "ARTISTIC-2.0",
]);

const WEAK_COPYLEFT_SET = new Set([
  "MPL-2.0",
  "LGPL-2.0",
  "LGPL-2.0-ONLY",
  "LGPL-2.0-OR-LATER",
  "LGPL-2.1",
  "LGPL-2.1-ONLY",
  "LGPL-2.1-OR-LATER",
  "LGPL-3.0",
  "LGPL-3.0-ONLY",
  "LGPL-3.0-OR-LATER",
  "EPL-1.0",
  "EPL-2.0",
  "CDDL-1.0",
  "CDDL-1.1",
]);

const RESTRICTED_PATTERNS = [
  "AGPL",
  "SSPL",
  "BUSL",
  "BSL-1",
  "COMMONS-CLAUSE",
  "COMMONS CLAUSE",
  "CC-BY-NC",
  "CC-BY-ND",
  "NON-COMMERCIAL",
  "PROPRIETARY",
  "UNLICENSED",
  "SEE LICENSE",
  "EUPL",
  "CPAL",
  "OSL-",
  "GPL-",
  "GPLV2",
  "GPLV3",
];

const KNOWN_SPDX_LOOKUP = {
  requests: "Apache-2.0",
  urllib3: "MIT",
  fastapi: "MIT",
  pydantic: "MIT",
  uvicorn: "BSD-3-Clause",
  flask: "BSD-3-Clause",
  django: "BSD-3-Clause",
  numpy: "BSD-3-Clause",
  pandas: "BSD-3-Clause",
  pillow: "MIT-CMU",
  pytest: "MIT",
  boto3: "Apache-2.0",
  cryptography: "(Apache-2.0 OR BSD-3-Clause)",
  sqlalchemy: "MIT",
  httpx: "BSD-3-Clause",
  click: "BSD-3-Clause",
  jinja2: "BSD-3-Clause",
  pyyaml: "MIT",
  certifi: "MPL-2.0",
  chardet: "LGPL-2.1-or-later",
  psycopg2: "LGPL-3.0-or-later",
  "psycopg2-binary": "LGPL-3.0-or-later",
  mysqlclient: "GPL-2.0-or-later",
  pyqt5: "GPL-3.0-only",
  pyqt6: "GPL-3.0-only",
  pymupdf: "AGPL-3.0-only",
  fitz: "AGPL-3.0-only",
  ghostscript: "AGPL-3.0-or-later",
  serde: "(MIT OR Apache-2.0)",
  tokio: "MIT",
  reqwest: "(MIT OR Apache-2.0)",
  clap: "(MIT OR Apache-2.0)",
};

export function isLicenseAuditPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-LA-") || upper.startsWith("FS-PRO-BUNDLE-");
}

function classifySingleToken(tok) {
  const u = String(tok || "")
    .trim()
    .replace(/^[()]+|[()]+$/g, "")
    .toUpperCase();
  if (!u || u === "UNKNOWN" || u === "NONE" || u === "NULL") return "UNKNOWN";
  if (PERMISSIVE_SET.has(u) || u.startsWith("MIT-") || u === "BSD-4-CLAUSE") return "PERMISSIVE";
  if (WEAK_COPYLEFT_SET.has(u) || u.startsWith("LGPL") || u.startsWith("MPL-")) return "WEAK_COPYLEFT";
  if (u === "GPL" || RESTRICTED_PATTERNS.some((p) => u.includes(p))) return "RESTRICTED";
  return "UNKNOWN";
}

export function classifySpdxBrowser(expr) {
  if (!expr || !String(expr).trim()) {
    return { tier: "UNKNOWN", reason: "No license declared in lockfile." };
  }
  const cleaned = String(expr).trim();
  const upper = cleaned.toUpperCase();

  if (upper.includes(" OR ") && !upper.includes(" AND ")) {
    const branches = cleaned
      .split(/\bOR\b/i)
      .map((s) => s.replace(/^[()\s]+|[()\s]+$/g, ""))
      .filter(Boolean);
    const tiers = branches.map(classifySingleToken);
    if (tiers.includes("PERMISSIVE")) {
      return { tier: "PERMISSIVE", reason: `Dual/multi-licensed (${cleaned}); permissive election available.` };
    }
    if (tiers.includes("WEAK_COPYLEFT")) {
      return { tier: "WEAK_COPYLEFT", reason: `Multi-licensed (${cleaned}); weak-copyleft election available.` };
    }
    if (tiers.includes("RESTRICTED")) {
      return { tier: "RESTRICTED", reason: `All branches in (${cleaned}) carry copyleft/commercial restrictions.` };
    }
  }

  if (upper.includes(" AND ")) {
    const parts = cleaned
      .split(/\bAND\b/i)
      .map((s) => s.replace(/^[()\s]+|[()\s]+$/g, ""))
      .filter(Boolean);
    const tiers = parts.map(classifySingleToken);
    if (tiers.includes("RESTRICTED")) {
      return { tier: "RESTRICTED", reason: `Compound AND license (${cleaned}) imposes viral/commercial limits.` };
    }
    if (tiers.includes("WEAK_COPYLEFT")) {
      return { tier: "WEAK_COPYLEFT", reason: `Compound AND license (${cleaned}) includes file-level weak copyleft.` };
    }
    if (tiers.every((t) => t === "PERMISSIVE")) {
      return { tier: "PERMISSIVE", reason: `Compound permissive license (${cleaned}).` };
    }
    return { tier: "UNKNOWN", reason: `Unrecognized token in (${cleaned}).` };
  }

  const tier = classifySingleToken(cleaned);
  const reasons = {
    PERMISSIVE: `Commercial-safe permissive license (${cleaned}).`,
    WEAK_COPYLEFT: `Weak copyleft (${cleaned}) — keep library files unmodified & retain notice.`,
    RESTRICTED: `Viral copyleft or restricted license (${cleaned}) — blocks closed-source distribution!`,
    UNKNOWN: `Unverified license (${cleaned}) — manual review recommended.`,
  };
  return { tier, reason: reasons[tier] };
}

function makePurl(eco, name, version) {
  const ver = String(version || "0.0.0").trim() || "0.0.0";
  if (eco === "npm" && name.startsWith("@") && name.includes("/")) {
    const [scope, pkg] = name.split("/", 2);
    return `pkg:npm/%40${scope.slice(1)}/${pkg}@${ver}`;
  }
  return `pkg:${eco}/${name}@${ver}`;
}

function extractNpmLicense(meta) {
  if (!meta || typeof meta !== "object") return "";
  if (typeof meta.license === "string") return meta.license.trim();
  if (meta.license && typeof meta.license === "object" && meta.license.type) return String(meta.license.type);
  if (Array.isArray(meta.licenses) && meta.licenses.length > 0) {
    return meta.licenses.map((x) => (x && typeof x === "object" ? x.type : x)).join(" OR ");
  }
  return "";
}

export function auditLockfileBrowser(rawInput, appName = "commercial-app") {
  let rawDeps = [];
  let ecosystem = "npm";

  const obj = typeof rawInput === "string" ? null : rawInput;
  const text = typeof rawInput === "string" ? rawInput.replace(/^\uFEFF/, "").trim() : "";

  if (obj || text.startsWith("{")) {
    const data = obj || JSON.parse(text);
    if (Array.isArray(data.packages)) {
      ecosystem = "composer";
      for (const p of data.packages) {
        if (!p || !p.name) continue;
        const ver = String(p.version || "0.0.0").replace(/^v/, "");
        const lic = Array.isArray(p.license) ? p.license.join(" OR ") : String(p.license || "");
        rawDeps.push([String(p.name), ver, lic]);
      }
    } else if (data.packages && typeof data.packages === "object") {
      ecosystem = "npm";
      const seen = new Set();
      for (const [pkgPath, meta] of Object.entries(data.packages)) {
        if (pkgPath === "" || !meta || typeof meta !== "object") continue;
        const name = String(meta.name || pkgPath.split("node_modules/").pop()).trim();
        const ver = String(meta.version || "0.0.0").trim();
        const key = `${name}@${ver}`;
        if (name && !seen.has(key)) {
          seen.add(key);
          rawDeps.push([name, ver, extractNpmLicense(meta)]);
        }
      }
    } else if (data.dependencies && typeof data.dependencies === "object") {
      ecosystem = "npm";
      for (const [name, val] of Object.entries(data.dependencies)) {
        if (val && typeof val === "object") {
          rawDeps.push([name, String(val.version || "0.0.0"), extractNpmLicense(val)]);
        } else {
          const ver = String(val || "").replace(/^[\^~>=<\s]+/, "") || "0.0.0";
          rawDeps.push([name, ver, KNOWN_SPDX_LOOKUP[name.toLowerCase()] || ""]);
        }
      }
    }
  } else if (text.includes("[[package]]")) {
    ecosystem = "cargo";
    for (const blk of text.split("[[package]]").slice(1)) {
      const mName = blk.match(/^\s*name\s*=\s*"([^"]+)"/m);
      const mVer = blk.match(/^\s*version\s*=\s*"([^"]+)"/m);
      const mLic = blk.match(/^\s*license\s*=\s*"([^"]+)"/m);
      if (mName) {
        const name = mName[1];
        rawDeps.push([name, mVer ? mVer[1] : "0.0.0", mLic ? mLic[1] : KNOWN_SPDX_LOOKUP[name.toLowerCase()] || ""]);
      }
    }
  } else {
    ecosystem = "pypi";
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#") || line.startsWith("-")) continue;
      const mLic = line.match(/#\s*(?:spdx|license)\s*:\s*([^\r\n]+)/i);
      const code = line.split("#")[0].split(";")[0].trim();
      const mPkg = code.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|~=|>=|<=|>|<)?\s*([A-Za-z0-9_.+-]*)/);
      if (mPkg) {
        const name = mPkg[1];
        const ver = mPkg[2] || "0.0.0";
        const lic = mLic ? mLic[1].trim() : KNOWN_SPDX_LOOKUP[name.toLowerCase()] || "";
        rawDeps.push([name, ver, lic]);
      }
    }
  }

  let permissiveCount = 0;
  let weakCopyleftCount = 0;
  let restrictedCount = 0;
  let unknownCount = 0;
  const dependencies = [];
  const blockers = [];

  for (const [name, version, licRaw] of rawDeps) {
    const licExpr = licRaw.trim() || KNOWN_SPDX_LOOKUP[name.toLowerCase()] || "UNKNOWN";
    const { tier, reason } = classifySpdxBrowser(licExpr === "UNKNOWN" ? "" : licExpr);
    const rec = {
      ecosystem,
      name,
      version,
      licenseExpr: licExpr,
      riskTier: tier,
      purl: makePurl(ecosystem, name, version),
      reason,
    };
    dependencies.push(rec);
    if (tier === "PERMISSIVE") permissiveCount += 1;
    else if (tier === "WEAK_COPYLEFT") weakCopyleftCount += 1;
    else if (tier === "RESTRICTED") {
      restrictedCount += 1;
      blockers.push(rec);
    } else unknownCount += 1;
  }

  const penalty = restrictedCount * 25 + weakCopyleftCount * 4 + unknownCount * 3;
  const complianceScore = Math.max(0, Math.min(100, 100 - penalty));

  const cyclonedxSbom = JSON.stringify(
    {
      bomFormat: "CycloneDX",
      specVersion: "1.5",
      version: 1,
      metadata: {
        component: { type: "application", name: appName },
        tools: [{ vendor: "ForgeSuite Studio", name: "LicenseAudit Studio", version: "1.0.0" }],
      },
      components: dependencies.map((d) => ({
        type: "library",
        name: d.name,
        version: d.version,
        purl: d.purl,
        ...(d.licenseExpr !== "UNKNOWN" ? { licenses: [{ license: { name: d.licenseExpr } }] } : {}),
      })),
    },
    null,
    2
  );

  const thirdPartyNotices = [
    `THIRD-PARTY OPEN SOURCE SOFTWARE NOTICES — ${appName}`,
    "=".repeat(68),
    `Ecosystem: ${ecosystem} · Components: ${dependencies.length}`,
    "",
    ...dependencies
      .slice()
      .sort((a, b) => a.name.localeCompare(b.name))
      .map((d) => `* ${d.name} (${d.version}) — License: ${d.licenseExpr} [${d.purl}]`),
    "",
  ].join("\n");

  const markdownReport = [
    `# LicenseAudit Report — Score: ${complianceScore}/100 (${ecosystem})`,
    "",
    `- **Packages Audited**: ${dependencies.length} (${permissiveCount} Permissive · ${weakCopyleftCount} Weak Copyleft · **${restrictedCount} Restricted/Viral** · ${unknownCount} Unknown)`,
    "",
    "## Commercial Distribution Blockers",
    ...(blockers.length
      ? blockers.map((b) => `- **[CRITICAL] \`${b.name}@${b.version}\`** (\`${b.licenseExpr}\`): ${b.reason}`)
      : ["- Zero viral copyleft or BSL/SSPL blockers detected!"]),
  ].join("\n");

  return {
    ecosystem,
    totalDependencies: dependencies.length,
    permissiveCount,
    weakCopyleftCount,
    restrictedCount,
    unknownCount,
    complianceScore,
    dependencies,
    blockers,
    cyclonedxSbom,
    thirdPartyNotices,
    markdownReport,
  };
}
