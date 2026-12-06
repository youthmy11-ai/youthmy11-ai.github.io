import { validateLicenseKeyFormat } from "./checkout.js";

export function isElasticGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-EL-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const SECURITY_DISABLED_RE = /(?:xpack\.security\.enabled\s*:\s*false|plugins\.security\.disabled\s*:\s*true|network\.host\s*:\s*["']?0\.0\.0\.0["']?)/i;
const PAINLESS_SCRIPT_INJECTION_RE = /script\s*:\s*\{[\s\S]{0,120}?source\s*:\s*`[^`]*\$\{/i;
const DESTRUCTIVE_WILDCARD_OR_LEADING_GLOB_RE = /(?:action\.destructive_requires_name\s*:\s*false|allow_leading_wildcard\s*:\s*true)/i;
const DEEP_WINDOW_OOM_RE = /max_result_window\s*:\s*(?:[5-9]\d{4}|\d{6,})/i;

export function buildHardenedElasticBlueprintBrowser() {
  return `# Hardened Elasticsearch 8 / OpenSearch 2 Config (TLS + RBAC + Named Deletes + PIT Pagination)
network.host: 127.0.0.1
xpack.security.enabled: true
xpack.security.http.ssl.enabled: true
xpack.security.transport.ssl.enabled: true
action.destructive_requires_name: true
index.max_result_window: 10000

// Hardened Search DSL: parameterized params.boost + simple_query_string + search_after PIT
await esClient.search({
  index: "orders-v1",
  size: 50,
  search_after: cursorSortValues,
  query: {
    script_score: {
      query: { simple_query_string: { query: String(req.query.q).slice(0, 120), fields: ["title", "sku"] } },
      script: { source: "doc['total'].value * params.boost", params: { boost: Number(req.query.boost) || 1 } },
    },
  },
});`;
}

export function auditElasticCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (SECURITY_DISABLED_RE.test(active)) {
    findings.push({
      ruleId: "EL_XPACK_SECURITY_DISABLED_OR_PUBLIC_9200_BIND",
      severity: "critical",
      title: "Cluster disables `xpack.security` / OpenSearch security or binds `0.0.0.0:9200`, exposing indices to ransomware wipes!",
      remediation: "Enable `xpack.security.enabled: true` + HTTP/transport TLS 1.3 and bind `network.host` to private VPC or localhost.",
    });
  }

  if (PAINLESS_SCRIPT_INJECTION_RE.test(active)) {
    findings.push({
      ruleId: "EL_PAINLESS_SCRIPT_SOURCE_INTERPOLATION_INJECTION",
      severity: "critical",
      title: "User input interpolated directly into Elasticsearch Painless `script.source` (compilation storm & injection)!",
      remediation: "Keep Painless `script.source` static and pass dynamic values exclusively via `script.params`.",
    });
  }

  if (DESTRUCTIVE_WILDCARD_OR_LEADING_GLOB_RE.test(active)) {
    findings.push({
      ruleId: "EL_DESTRUCTIVE_WILDCARD_DELETE_OR_LEADING_GLOB_DOS",
      severity: "high",
      title: "`action.destructive_requires_name: false` (`_all` wipe risk) or `allow_leading_wildcard: true` (Lucene FST DoS)!",
      remediation: "Enforce `action.destructive_requires_name: true` and replace leading wildcards with `edge_ngram` or `simple_query_string`.",
    });
  }

  if (DEEP_WINDOW_OOM_RE.test(active)) {
    findings.push({
      ruleId: "EL_EXCESSIVE_MAX_RESULT_WINDOW_HEAP_OOM",
      severity: "medium",
      title: "`index.max_result_window >= 50,000` causes coordinating-node JVM heap OOM on deep `from+size` pagination!",
      remediation: "Keep `index.max_result_window <= 10,000` and paginate deep sets with `search_after` + Point-in-Time (`PIT`).",
    });
  }

  const weights = { critical: 35, high: 20, medium: 15 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    findings,
    hardenedElastic: buildHardenedElasticBlueprintBrowser(),
  };
}
