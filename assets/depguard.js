import { validateLicenseKeyFormat } from "./checkout.js";

export function isDepGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-DP-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const LIFECYCLE_HOOK_RE = /"(?:preinstall|install|postinstall)"\s*:\s*"[^"]*(?:curl|wget|powershell|bash|\bsh\b|node\s+|python\s+|eval)/i;
const EXTRA_INDEX_CONFUSION_RE = /--extra-index-url\s+https?:\/\//i;
const UNPINNED_GIT_OR_HTTP_DEP_RE = /(?:"http:\/\/[^"]+\.tgz"|"git\+https?:\/\/[^"#]+(?:#(?:main|master|HEAD))?")/i;
const FLOATING_STAR_LATEST_RE = /"[a-zA-Z0-9@_./-]+"\s*:\s*"(?:\*|latest)"/;
const UNFROZEN_CI_INSTALL_RE = /\b(?:RUN|run:)\s*(?:npm\s+install|yarn\s+install(?!\s+--frozen-lockfile)|pnpm\s+install(?!\s+--frozen-lockfile))\b/;

export function buildHardenedDepsBlueprintBrowser() {
  return `# Hardened .npmrc + Scoped Registry + Frozen Lockfile CI Gate
ignore-scripts=true
@acme:registry=https://npm.pkg.github.com/
audit=true

# Hardened pip / uv install (No --extra-index-url dependency confusion)
# pip install --index-url https://pypi.internal.acme.io/simple --require-hashes -r requirements.lock

# Hardened CI step:
# RUN npm ci --ignore-scripts`;
}

export function auditDepSupplyChainBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => {
      const s = ln.trim();
      return !s.startsWith("# Hardened") && !s.startsWith("# pip ") && !s.startsWith("# RUN ");
    })
    .join("\n");

  const findings = [];

  if (LIFECYCLE_HOOK_RE.test(active)) {
    findings.push({
      ruleId: "DP_SUSPICIOUS_POSTINSTALL_LIFECYCLE_EXEC",
      severity: "critical",
      title: "`preinstall` / `postinstall` lifecycle hook executes shell/network commands — #1 npm supply-chain credential-stealer vector!",
      remediation: "Enforce `ignore-scripts=true` in `.npmrc` and run `npm ci --ignore-scripts` in CI.",
    });
  }

  if (EXTRA_INDEX_CONFUSION_RE.test(active)) {
    findings.push({
      ruleId: "DP_PYPI_EXTRA_INDEX_DEPENDENCY_CONFUSION",
      severity: "critical",
      title: "`--extra-index-url` checks public PyPI alongside private index — higher-versioned attacker package hijacks install (Dependency Confusion)!",
      remediation: "Use `--index-url` pointing exclusively to your mirror/proxy, `--require-hashes`, and scoped `@org/` namespaces.",
    });
  }

  if (UNPINNED_GIT_OR_HTTP_DEP_RE.test(active)) {
    findings.push({
      ruleId: "DP_INSECURE_HTTP_OR_UNPINNED_GIT_DEPENDENCY",
      severity: "high",
      title: "Dependency fetched over cleartext `http://` or mutable `#main`/`#master` Git branch without immutable commit SHA + `sha512` integrity!",
      remediation: "Pin exact 40-char commit SHAs and HTTPS `sha512-...` lockfile integrity hashes.",
    });
  }

  if (FLOATING_STAR_LATEST_RE.test(active)) {
    findings.push({
      ruleId: "DP_FLOATING_STAR_OR_LATEST_VERSION_RANGE",
      severity: "high",
      title: "Wildcard `*` or `latest` version specifier allows instant unreviewed malicious major releases (`@solana/web3.js`-style compromise)!",
      remediation: "Pin exact SemVer versions (`save-exact=true`) and set `minimumReleaseAge` cooldowns.",
    });
  }

  if (UNFROZEN_CI_INSTALL_RE.test(active)) {
    findings.push({
      ruleId: "DP_UNFROZEN_NPM_INSTALL_IN_CI_DOCKER",
      severity: "medium",
      title: "CI / Dockerfile runs mutable `npm install` instead of deterministic `npm ci --ignore-scripts`",
      remediation: "Replace `npm install` in CI/Docker with `npm ci --ignore-scripts` or `pnpm install --frozen-lockfile`.",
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
    hardenedDeps: buildHardenedDepsBlueprintBrowser(),
  };
}
