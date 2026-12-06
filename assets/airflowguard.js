import { validateLicenseKeyFormat } from "./checkout.js";

export function isAirflowGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-AF-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const BASH_JINJA_CONF_RCE_RE = /bash_command\s*=\s*[f"'][^\r\n]*\{\{\s*(?:dag_run\.conf|params)\b/i;
const WEBSERVER_EXPOSED_RE = /(?:expose_config\s*=\s*True|AUTH_ROLE_PUBLIC\s*=\s*["'](?:Admin|Viewer|User|Op)["']|airflow\.api\.auth\.backend\.default)/i;
const TOP_LEVEL_VAR_GET_RE = /^[A-Za-z_][A-Za-z0-9_]*\s*=\s*(?:Variable\.get|BaseHook\.get_connection)\s*\(/m;
const PLAINTEXT_SECRET_XCOM_RE = /xcom_push\s*\([^\)]*(?:secret|password|token|api_key|private_key)/i;

export function buildHardenedAirflowBlueprintBrowser() {
  return `# Hardened Airflow 2.x DAG: Env-Isolated BashOperator + Lazy Jinja/Secrets Backend + Locked Webserver RBAC
# [webserver] expose_config = False
# AUTH_ROLE_PUBLIC = 'Deny'
from airflow import DAG
from airflow.operators.bash import BashOperator

with DAG("tenant_export", render_template_as_native_obj=False) as dag:
    run_export = BashOperator(
        task_id="run_export",
        bash_command='python export.py --tenant "$TENANT_SLUG"',
        env={
            "TENANT_SLUG": "{{ dag_run.conf.get('tenant', '') }}",
            "BILLING_ENDPOINT": "{{ var.value.billing_endpoint }}",
        },
        append_env=False,
    )`;
}

export function auditAirflowCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (BASH_JINJA_CONF_RCE_RE.test(raw)) {
    findings.push({
      ruleId: "AF_BASHOPERATOR_JINJA_DAG_RUN_CONF_INJECTION",
      severity: "critical",
      title: "`BashOperator` interpolates `{{ dag_run.conf / params }}` directly into `bash_command` shell string (OS Command Injection)!",
      remediation: "Pass dynamic parameters via `BashOperator(env={'ARG': '{{ dag_run.conf... }}'})` and reference `\"$ARG\"` in `bash_command`.",
    });
  }

  if (WEBSERVER_EXPOSED_RE.test(raw)) {
    findings.push({
      ruleId: "AF_WEBSERVER_EXPOSE_CONFIG_OR_PUBLIC_ADMIN_ROLE",
      severity: "critical",
      title: "Airflow Webserver enables `expose_config = True`, public `AUTH_ROLE_PUBLIC`, or unauthenticated `default` API backend!",
      remediation: "Set `expose_config = False`, `AUTH_ROLE_PUBLIC = 'Deny'`, and enforce session/JWT RBAC authentication backends.",
    });
  }

  if (TOP_LEVEL_VAR_GET_RE.test(raw)) {
    findings.push({
      ruleId: "AF_TOP_LEVEL_VARIABLE_GET_METADATA_DB_DOS",
      severity: "high",
      title: "Top-level `Variable.get()` / `BaseHook.get_connection()` runs on every 30s DAG parse cycle, exhausting Metadata DB pools!",
      remediation: "Defer lookups inside task callables or use lazy Jinja `{{ var.value.key }}` templates resolved only at task runtime.",
    });
  }

  if (PLAINTEXT_SECRET_XCOM_RE.test(raw)) {
    findings.push({
      ruleId: "AF_PLAINTEXT_SECRET_TOKEN_IN_XCOM_PUSH",
      severity: "medium",
      title: "Sensitive secret/token/password pushed to Airflow XCom (stored unencrypted in Metadata DB & visible in UI)!",
      remediation: "Fetch credentials inside tasks from Vault / AWS / GCP Secrets Backend and never serialize secrets into XCom.",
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
    safeBlueprint: buildHardenedAirflowBlueprintBrowser(),
  };
}
