import { validateLicenseKeyFormat } from "./checkout.js";

export function isDbtGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-DK-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const PROFILES_PLAINTEXT_SECRET_RE = /(?:password|private_key_passphrase|token|secret)\s*:\s*['"]?(?!\{\{\s*env_var\()[A-Za-z0-9_!@#$%^&*.-]{8,}/i;
const JINJA_SQL_INJECTION_RE = /(?:run_query\s*\([^\)]*(?:~|\{\{\s*var\()|post_hook\s*=\s*['"][^'"]*\{\{\s*var\()/i;
const INCREMENTAL_MODEL_RE = /materialized\s*=\s*['"]incremental['"]/i;
const IS_INCREMENTAL_GUARD_RE = /is_incremental\s*\(\s*\)/i;
const SCHEMA_CHANGE_GUARD_RE = /on_schema_change\s*=\s*['"](?:fail|sync_all_columns)['"]/i;

export function buildHardenedDbtBlueprintBrowser() {
  return `# profiles.yml -> private_key_path: "{{ env_var('DBT_SNOWFLAKE_KEY_PATH') }}"
{{
  config(
    materialized = 'incremental',
    unique_key = 'order_id',
    on_schema_change = 'fail'
  )
}}
SELECT order_id, amount_cents
FROM {{ ref('stg_orders') }}
{% if is_incremental() %}
  WHERE updated_at > (SELECT COALESCE(MAX(updated_at), '1970-01-01') FROM {{ this }})
{% endif %}`;
}

export function auditDbtCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (PROFILES_PLAINTEXT_SECRET_RE.test(raw)) {
    findings.push({
      ruleId: "DK_PROFILES_YML_PLAINTEXT_WAREHOUSE_CREDENTIAL",
      severity: "critical",
      title: "dbt `profiles.yml` hardcodes plaintext warehouse password/token instead of `{{ env_var('...') }}`!",
      remediation: "Inject credentials exclusively via `{{ env_var('...') }}` or OIDC / RSA keypair auth.",
    });
  }

  if (JINJA_SQL_INJECTION_RE.test(raw)) {
    findings.push({
      ruleId: "DK_RUN_QUERY_OR_HOOK_JINJA_VAR_SQL_INJECTION",
      severity: "critical",
      title: "dbt `run_query()` or `post_hook` interpolates unvalidated CLI `var()` directly into warehouse SQL!",
      remediation: "Validate `var()` against a strict allowlist macro before emitting DDL/DML identifiers.",
    });
  }

  if (INCREMENTAL_MODEL_RE.test(raw) && !IS_INCREMENTAL_GUARD_RE.test(raw)) {
    findings.push({
      ruleId: "DK_INCREMENTAL_MODEL_MISSING_IS_INCREMENTAL_FILTER",
      severity: "high",
      title: "`materialized='incremental'` model omits `{% if is_incremental() %}`, scanning the entire upstream table every run!",
      remediation: "Gate incremental runs with `{% if is_incremental() %} WHERE updated_at > ... {% endif %}`.",
    });
  }

  if (INCREMENTAL_MODEL_RE.test(raw) && !SCHEMA_CHANGE_GUARD_RE.test(raw)) {
    findings.push({
      ruleId: "DK_INCREMENTAL_MISSING_UNIQUE_KEY_OR_SCHEMA_CHANGE_GUARD",
      severity: "medium",
      title: "Incremental dbt model omits explicit `on_schema_change = 'fail' / 'sync_all_columns'`, risking silent column drops!",
      remediation: "Set `unique_key` and `on_schema_change = 'fail'` on financial/audit incremental models.",
    });
  }

  const penalty = findings.reduce(
    (sum, f) => sum + (f.severity === "critical" ? 32 : f.severity === "high" ? 20 : 15),
    0
  );
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 95 ? "A+" : score >= 85 ? "A" : score >= 70 ? "B" : score >= 50 ? "C" : "F";
  return {
    score,
    grade,
    findings,
    safeBlueprint: buildHardenedDbtBlueprintBrowser(),
  };
}
