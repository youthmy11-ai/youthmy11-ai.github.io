import { validateLicenseKeyFormat } from "./checkout.js";

export function isN8nGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-N8-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const UNAUTH_WEBHOOK_RE = /n8n-nodes-base\.webhook[\s\S]{0,260}?"authentication"\s*:\s*"none"|(?:"authentication"\s*:\s*"none"[\s\S]{0,260}?n8n-nodes-base\.webhook)/i;
const EXEC_CMD_JSON_RCE_RE = /executeCommand[\s\S]{0,260}?\$json|\$json[\s\S]{0,160}?executeCommand/i;
const HARDCODED_HEADER_SECRET_RE = /(?:"name"\s*:\s*"(?:Authorization|X-API-Key|Api-Key)"\s*,\s*"value"\s*:\s*"(?!=\{\{\s*\$credentials)[^"]{8,}")/i;
const ENV_ACCESS_UNBLOCKED_RE = /(?:N8N_BLOCK_ENV_ACCESS_IN_NODE\s*=\s*false|\{\{\s*\$env\.)/i;

export function buildHardenedN8nBlueprintBrowser() {
  return `{
  "meta": { "env": "N8N_BLOCK_ENV_ACCESS_IN_NODE=true; N8N_ENFORCE_SETTINGS_FILE_PERMISSIONS=true" },
  "nodes": [
    {
      "type": "n8n-nodes-base.webhook",
      "parameters": { "path": "sync-crm", "authentication": "headerAuth" },
      "credentials": { "httpHeaderAuth": { "id": "cred_hmac_webhook_1" } }
    },
    {
      "type": "n8n-nodes-base.httpRequest",
      "parameters": { "url": "https://api.crm.acme.io/v1/contacts" },
      "credentials": { "httpBearerAuth": { "id": "cred_crm_vault_2" } }
    }
  ]
}`;
}

export function auditN8nCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (UNAUTH_WEBHOOK_RE.test(raw)) {
    findings.push({
      ruleId: "N8_UNAUTHENTICATED_PUBLIC_WEBHOOK_TRIGGER",
      severity: "critical",
      title: "n8n Webhook trigger sets `authentication: 'none'`, exposing downstream LLM/DB/API actions to public abuse!",
      remediation: "Require `headerAuth` / `jwtAuth` on Webhook triggers and verify HMAC signatures before running agent nodes.",
    });
  }

  if (EXEC_CMD_JSON_RCE_RE.test(raw)) {
    findings.push({
      ruleId: "N8_EXECUTE_COMMAND_JSON_EXPRESSION_RCE",
      severity: "critical",
      title: "`executeCommand` node interpolates untrusted `$json` webhook payload directly into OS shell command!",
      remediation: "Replace `executeCommand` shell calls with typed HTTP/SDK nodes and disable `executeCommand` in `NODES_EXCLUDE`.",
    });
  }

  if (HARDCODED_HEADER_SECRET_RE.test(raw)) {
    findings.push({
      ruleId: "N8_HARDCODED_AUTH_TOKEN_IN_WORKFLOW_JSON",
      severity: "high",
      title: "Plaintext `Authorization` / `API-Key` header hardcoded inside exported n8n workflow JSON!",
      remediation: "Move secrets into n8n encrypted Credentials store (`httpBearerAuth` / `httpHeaderAuth`) referenced by ID.",
    });
  }

  if (ENV_ACCESS_UNBLOCKED_RE.test(raw)) {
    findings.push({
      ruleId: "N8_ENV_VARIABLE_EXPRESSION_ACCESS_UNBLOCKED",
      severity: "medium",
      title: "`N8N_BLOCK_ENV_ACCESS_IN_NODE=false` or `{{$env.*}}` expression exposes host secrets to workflow prompt injection!",
      remediation: "Set `N8N_BLOCK_ENV_ACCESS_IN_NODE=true` and `N8N_ENFORCE_SETTINGS_FILE_PERMISSIONS=true`.",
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
    safeBlueprint: buildHardenedN8nBlueprintBrowser(),
  };
}
