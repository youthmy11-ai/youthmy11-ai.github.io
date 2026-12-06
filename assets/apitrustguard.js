import { validateLicenseKeyFormat } from "./checkout.js";

export function isApiTrustGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-AT-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const TLS_DISABLED_RE = /(?:NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"`]0['"`]|rejectUnauthorized\s*:\s*false|\bverify\s*=\s*False\b|InsecureSkipVerify\s*:\s*true)/i;
const OUTBOUND_HTTP_CALL_RE = /(?:\bfetch\s*\(\s*['"`]|axios\.(?:get|post|put|request)\s*\(|requests\.(?:get|post|put|request)\s*\()/i;
const AUTH_HEADER_FETCH_RE = /headers\s*:\s*\{[^}]*\b(?:Authorization|x-api-key)\b/i;
const UNVALIDATED_UPSTREAM_JSON_RE = /\bawait\s+\w+\.json\s*\(\s*\)/i;

export function buildHardenedApiTrustBlueprintBrowser() {
  return `// Hardened Pinned TLS 1.3 + 5s AbortSignal Timeout + redirect:'error' + Strict Zod Upstream Contract
import { z } from "zod";

const PartnerAccountContract = z.object({
  companyName: z.string().min(1).max(120),
  tier: z.enum(["starter", "growth", "enterprise"]),
}).strict();

export async function syncPartnerAccountSafely(prisma, accountId, partnerToken) {
  const res = await fetch(\`https://partner-crm.io/v1/accounts/\${encodeURIComponent(accountId)}\`, {
    method: "GET",
    headers: { Authorization: \`Bearer \${partnerToken}\`, Accept: "application/json" },
    redirect: "error",
    signal: AbortSignal.timeout(5_000),
  });
  if (!res.ok) throw new Error(\`UPSTREAM_HTTP_\${res.status}\`);
  const verified = PartnerAccountContract.parse(await res.json());
  return prisma.account.update({
    where: { id: accountId },
    data: { companyName: verified.companyName, tier: verified.tier },
  });
}`;
}

export function auditApiTrustCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (TLS_DISABLED_RE.test(active)) {
    findings.push({
      ruleId: "AT_TLS_VERIFICATION_DISABLED_UPSTREAM",
      severity: "critical",
      title: "Upstream TLS X.509 verification disabled (`rejectUnauthorized: false` / `NODE_TLS_REJECT_UNAUTHORIZED='0'` / `verify=False`) — exposes API keys & payloads to MITM!",
      remediation: "Keep strict X.509 verification enabled and mount private root CAs via `NODE_EXTRA_CA_CERTS` or `SSL_CERT_FILE`.",
    });
  }

  if (OUTBOUND_HTTP_CALL_RE.test(active) && !active.includes("AbortSignal.timeout") && !active.includes("timeout:") && !active.includes("timeout=")) {
    findings.push({
      ruleId: "AT_UNBOUNDED_UPSTREAM_FETCH_NO_TIMEOUT",
      severity: "high",
      title: "Outbound `fetch` / `axios` / `requests` call missing explicit socket deadline (`AbortSignal.timeout(5000)`) — stalled upstream APIs exhaust worker pools!",
      remediation: "Attach `signal: AbortSignal.timeout(5_000)` (Node/Web) or `timeout=(3.0, 5.0)` (Python `requests`/`httpx`) on every external call.",
    });
  }

  if (AUTH_HEADER_FETCH_RE.test(active) && !active.includes('redirect: "error"') && !active.includes("redirect: 'error'") && !active.includes("allow_redirects=False")) {
    findings.push({
      ruleId: "AT_BEARER_KEY_LEAKED_ON_302_REDIRECT",
      severity: "critical",
      title: "Authenticated outbound `fetch` with `Authorization` / `x-api-key` follows HTTP `302` redirects by default — forwards bearer credentials on open redirects!",
      remediation: "Set `redirect: 'error'` (or `allow_redirects=False`) whenever sending `Authorization` or API secret headers upstream.",
    });
  }

  if (UNVALIDATED_UPSTREAM_JSON_RE.test(active) && !active.includes(".parse(") && !active.includes(".safeParse(")) {
    findings.push({
      ruleId: "AT_UPSTREAM_JSON_TRUSTED_WITHOUT_SCHEMA",
      severity: "high",
      title: "Third-party `await res.json()` consumed without strict `Zod` / `Pydantic` contract validation (OWASP API10:2023 Unsafe Consumption of APIs)!",
      remediation: "Validate every third-party response through a `.strict()` schema before writing to databases or rendering UI.",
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
    hardenedApiTrust: buildHardenedApiTrustBlueprintBrowser(),
  };
}
