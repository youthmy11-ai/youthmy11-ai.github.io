import { validateLicenseKeyFormat } from "./checkout.js";

const NESTED_QUANT_RE = /\((?:\?:)?[^()]*?(?:\+|\*|\{\d+,\d*\})[^()]*?\)\s*(?:\+|\*|\{\d+,\d*\})/;
const OVERLAPPING_ALT_QUANT_RE = /\((?:\?:)?([^()|]+)\|([^()]+)\)\s*(?:\+|\*|\{\d+,\d*\})/g;
const MULTI_DOTSTAR_RE = /\.\*[^$\r\n]*\.\*/;

export function isRegexBenchPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-RB-") || upper.startsWith("FS-PRO-BUNDLE-");
}

export function rewriteSafeRegexBrowser(pattern, maxInputLen = 256) {
  let rewritten = String(pattern || "")
    .trim()
    .replace(/\((?:\?:)?(\[[^\]]+\]|\\[wdsWDS]|[a-zA-Z0-9_.+-])(?:\+|\*)\)\+/g, "$1+")
    .replace(/\((?:\?:)?(\[[^\]]+\]|\\[wdsWDS]|[a-zA-Z0-9_.+-])(?:\+|\*)\)\*/g, "$1*");
  if (rewritten.startsWith("^") && !rewritten.includes("(?=.{")) {
    rewritten = `^(?=.{1,${maxInputLen}}$)` + rewritten.slice(1);
  }
  return rewritten;
}

function pickPumpChar(pattern) {
  if (pattern.includes("\\d") || pattern.includes("[0-9]")) return "1";
  if (pattern.includes("\\s")) return " ";
  return "a";
}

export function auditRegexBrowser(pattern) {
  const pat = String(pattern || "").trim();
  if (!pat) throw new Error("Regex pattern must not be empty.");
  const compiled = new RegExp(pat);
  const findings = [];
  let complexityClass = "O(n) Linear";

  if (NESTED_QUANT_RE.test(pat)) {
    complexityClass = "O(2^n) Exponential ReDoS";
    findings.push({
      severity: "CRITICAL",
      code: "REDOS_NESTED_QUANTIFIER_EXPONENTIAL",
      detail: "Pattern contains nested quantifiers (star-height > 1, e.g. `(a+)+`), causing O(2^n) event-loop freeze!",
      remediation: "Collapse inner/outer quantifiers into a single repetition class and enforce max input length.",
    });
  }

  OVERLAPPING_ALT_QUANT_RE.lastIndex = 0;
  let m;
  while ((m = OVERLAPPING_ALT_QUANT_RE.exec(pat)) !== null) {
    const left = m[1].trim();
    const right = m[2].trim();
    if (left && right && (left[0] === right[0] || (left + right).includes("\\w") || (left + right).includes("."))) {
      complexityClass = "O(2^n) Exponential ReDoS";
      findings.push({
        severity: "CRITICAL",
        code: "REDOS_AMBIGUOUS_ALTERNATION_LOOP",
        detail: `Quantified alternation \`(${left}|${right})+\` has overlapping match paths, triggering exponential backtracking.`,
        remediation: "Factor out shared prefixes or make alternation branches mutually exclusive.",
      });
      break;
    }
  }

  if (MULTI_DOTSTAR_RE.test(pat)) {
    if (complexityClass === "O(n) Linear") complexityClass = "O(n^2) Polynomial";
    findings.push({
      severity: "HIGH",
      code: "REDOS_POLYNOMIAL_MULTI_DOTSTAR",
      detail: "Multiple unbounded `.*` wildcards cause O(n^2) quadratic backtracking on multi-KB strings.",
      remediation: "Replace `.*` with negated character classes (`[^/\\r\\n]*`).",
    });
  }

  if ((pat.includes("+") || pat.includes("*")) && !(pat.startsWith("^") && pat.endsWith("$"))) {
    findings.push({
      severity: "WARN",
      code: "REGEX_UNANCHORED_SLIDING_WINDOW",
      detail: "Quantified validator is not anchored at both `^` and `$`, allowing repeated sliding-window retries.",
      remediation: "Anchor full-string validators with `^...$` and bound input length.",
    });
  }

  const pump = pickPumpChar(pat);
  const probeTimingsUs = {};
  for (const n of [8, 12, 16]) {
    const probe = pump.repeat(n) + "!";
    const t0 = globalThis.performance.now();
    compiled.test(probe);
    probeTimingsUs[n] = Number(((globalThis.performance.now() - t0) * 1000).toFixed(2));
  }

  const safeRewrite = rewriteSafeRegexBrowser(pat);
  const penalty = findings.reduce(
    (acc, f) => acc + (f.severity === "CRITICAL" ? 45 : f.severity === "HIGH" ? 20 : f.severity === "WARN" ? 8 : 2),
    0
  );
  const safetyScore = Math.max(0, Math.min(100, 100 - penalty));

  const markdownReport = [
    `# RegexBench ReDoS Security Audit — Score: ${safetyScore}/100 (${complexityClass})`,
    "",
    `- Pattern: ${pat}`,
    `- Bounded Evil-Suffix Timings: N=8: ${probeTimingsUs[8]} µs · N=12: ${probeTimingsUs[12]} µs · N=16: ${probeTimingsUs[16]} µs`,
    `- Recommended Hardened Pattern: ${safeRewrite}`,
    "",
    "## Findings",
    ...(findings.length
      ? findings.map((f) => `- [${f.severity}] ${f.code}: ${f.detail} (Fix: ${f.remediation})`)
      : ["- Linear O(n) anchored pattern — safe against ReDoS backtracking bombs!"]),
  ].join("\n");

  return {
    pattern: pat,
    complexityClass,
    safetyScore,
    safeRewrite,
    probeTimingsUs,
    findings,
    markdownReport,
  };
}
