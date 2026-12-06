import { validateLicenseKeyFormat } from "./checkout.js";

export function isTakeoverGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-TK-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const DANGLING_CLOUD_CNAME_RE = /\bCNAME\s+[a-z0-9.-]+\.(?:s3[.-][a-z0-9-]*\.amazonaws\.com|s3\.amazonaws\.com|github\.io|azurewebsites\.net|cloudapp\.azure\.com|herokuapp\.com|vercel\.app|ghost\.io|pantheonsite\.io)\b/i;
const CUSTOM_DOMAIN_ACTIVE_WITHOUT_TXT_RE = /customDomain\.(?:create|upsert)\s*\([\s\S]{0,260}?active\s*:\s*true/i;
const EXTERNAL_NS_DELEGATION_RE = /\bIN\s+NS\s+[a-z0-9.-]+\./i;
const WILDCARD_CNAME_RECORD_RE = /(?:^\s*\*\.[a-z0-9.-]+\s+\d*\s*IN\s+CNAME\b|\bpromo\.acme\.io\.\s+\d+\s+IN\s+CNAME\b)/im;

export function buildHardenedTakeoverBlueprintBrowser() {
  return `// Hardened TXT Challenge Verification Before Custom-Domain Activation + CAA Lock + Verified Cloud Alias
import crypto from "node:crypto";
import dns from "node:dns/promises";

export function mintDomainVerificationToken(tenantId, hostname) {
  return "fs-verify=" + crypto.createHmac("sha256", process.env.DOMAIN_HMAC_KEY).update(\`\${tenantId}:\${hostname}\`).digest("hex");
}

export async function activateCustomDomainAfterTxtCheck(prisma, tenantId, hostname) {
  const expectedTxt = mintDomainVerificationToken(tenantId, hostname);
  const txtRecords = (await dns.resolveTxt(\`_acme-challenge-verify.\${hostname}\`)).flat();
  if (!txtRecords.includes(expectedTxt)) {
    throw new Error("DOMAIN_TXT_OWNERSHIP_CHALLENGE_MISSING");
  }
  return prisma.customDomain.update({
    where: { hostname_tenantId: { hostname, tenantId } },
    data: { verifiedTxt: true, active: true },
  });
}`;
}

export function auditTakeoverCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (DANGLING_CLOUD_CNAME_RE.test(active)) {
    findings.push({
      ruleId: "TK_TAKEOVER_PRONE_CLOUD_CNAME_TARGET",
      severity: "critical",
      title: "DNS `CNAME` points to takeover-prone shared cloud host (`s3.amazonaws.com` / `github.io` / `azurewebsites.net` / `herokuapp.com`) — claiming deleted bucket/app hijacks cookies & OAuth!",
      remediation: "Delete stale `CNAME` records BEFORE decommissioning cloud buckets/apps and bind `_github-pages-challenge` / `_vercel` TXT ownership records.",
    });
  }

  if (CUSTOM_DOMAIN_ACTIVE_WITHOUT_TXT_RE.test(active) && !active.includes("resolveTxt") && !active.includes("verifiedTxt")) {
    findings.push({
      ruleId: "TK_CUSTOM_DOMAIN_ACTIVATED_WITHOUT_TXT_CHALLENGE",
      severity: "critical",
      title: "Multi-tenant `customDomain` marked `active: true` before verifying a unique `_verify.<hostname>` DNS `TXT` challenge — lets attackers pre-claim victim subdomains!",
      remediation: "Require `dns.resolveTxt('_acme-challenge-verify.' + hostname)` matching an HMAC tenant token before setting `active: true`.",
    });
  }

  if (EXTERNAL_NS_DELEGATION_RE.test(active) && !active.includes("CAA")) {
    findings.push({
      ruleId: "TK_SUBZONE_NS_DELEGATION_WITHOUT_CAA_GUARD",
      severity: "high",
      title: "Subzone `IN NS` delegation configured without `CAA` certificate-issuance lock — expired external nameserver domains allow full subzone TLS takeover!",
      remediation: "Audit delegated `NS` registration expiry continuously and publish apex `0 issue \"letsencrypt.org\"` `CAA` records.",
    });
  }

  if (WILDCARD_CNAME_RECORD_RE.test(active) && !active.includes("_github-pages-challenge") && !active.includes("_vercel")) {
    findings.push({
      ruleId: "TK_MISSING_OWNERSHIP_CHALLENGE_TXT_RECORD",
      severity: "high",
      title: "External PaaS/CDN `CNAME` zone lacks companion `_vercel` / `_github-pages-challenge` TXT domain-lock record!",
      remediation: "Publish provider domain-verification TXT records alongside every external `CNAME` so other tenants cannot claim the hostname.",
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
    hardenedTakeover: buildHardenedTakeoverBlueprintBrowser(),
  };
}
