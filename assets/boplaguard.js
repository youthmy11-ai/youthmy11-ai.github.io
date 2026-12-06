import { validateLicenseKeyFormat } from "./checkout.js";

export function isBoplaGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-BP-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const MASS_ASSIGN_BODY_RE = /(?:\bdata\s*:\s*(?:req\.body|body|payload\b(?!\.))|\bObject\.assign\s*\(\s*\w+\s*,\s*req\.body\s*\)|\.(?:create|update|findByIdAndUpdate)\s*\(\s*(?:[^,)]+,\s*)?req\.body\s*\)|\*\*payload\.(?:dict|model_dump)\s*\()/i;
const PERMISSIVE_SCHEMA_RE = /(?:\.passthrough\s*\(\s*\)|extra\s*=\s*['"`]allow['"`]|\bas\s+[A-Z]\w*Dto\b)/i;
const ORM_USER_QUERY_WITHOUT_SELECT_RE = /prisma\.(?:user|account|member|customer|admin)\.(?:findUnique|findFirst|findMany|update|create)\s*\(\s*\{(?![\s\S]{0,280}?\b(?:select|omit)\s*:)/i;
const RAW_ENTITY_JSON_RETURN_RE = /res\.json\s*\(\s*(?:user|updatedUser|account|member|customer|users)\s*\)/i;

export function buildHardenedBoplaBlueprintBrowser() {
  return `// Hardened Strict Allowlist Schema (.strict() / extra='forbid') + Explicit Field Pick + Public Response DTO Select
import { z } from "zod";

const UpdateProfileInputSchema = z
  .object({
    displayName: z.string().trim().min(1).max(80),
    timezone: z.string().max(64).optional(),
  })
  .strict();

const PUBLIC_USER_SELECT = {
  id: true,
  displayName: true,
  timezone: true,
  plan: true,
  createdAt: true,
};

export async function updateCurrentUserSafely(prisma, sessionUserId, rawBody) {
  const cleanInput = UpdateProfileInputSchema.parse(rawBody);
  return prisma.user.update({
    where: { id: sessionUserId },
    data: {
      displayName: cleanInput.displayName,
      timezone: cleanInput.timezone,
    },
    select: PUBLIC_USER_SELECT,
  });
}`;
}

export function auditBoplaCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (MASS_ASSIGN_BODY_RE.test(active)) {
    findings.push({
      ruleId: "BP_ORM_MASS_ASSIGNMENT_UNFILTERED_BODY",
      severity: "critical",
      title: "Unfiltered `req.body` / `**payload.dict()` bound directly to ORM `.create()` / `.update()` — attackers overwrite `plan`, `credits`, `role`, or `isEmailVerified` (OWASP API3 Mass Assignment)!",
      remediation: "Parse request bodies with a strict allowlist schema and map explicit scalar properties into ORM `data: { ... }`.",
    });
  }

  if (ORM_USER_QUERY_WITHOUT_SELECT_RE.test(active) || RAW_ENTITY_JSON_RETURN_RE.test(active)) {
    findings.push({
      ruleId: "BP_EXCESSIVE_DATA_EXPOSURE_FULL_ENTITY_RETURN",
      severity: "critical",
      title: "Full ORM `user`/`account` entity queried without `select:`/`omit:` projection or serialized directly via `res.json(user)` — leaks `passwordHash`, `mfaSecret` & reset tokens!",
      remediation: "Always specify an explicit `select: PUBLIC_USER_SELECT` projection or map database models through a minimal response DTO.",
    });
  }

  if (PERMISSIVE_SCHEMA_RE.test(active)) {
    findings.push({
      ruleId: "BP_SCHEMA_PASSTHROUGH_OR_UNSAFE_DTO_CAST",
      severity: "high",
      title: "Validation schema uses `.passthrough()` / `extra='allow'` or compile-time-only TypeScript `as Dto` cast — unknown attacker properties survive runtime validation!",
      remediation: "Enforce Zod `.strict()` (or default strip) / Pydantic `ConfigDict(extra='forbid')` on every write endpoint.",
    });
  }

  const weights = { critical: 38, high: 24, medium: 10 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    findings,
    hardenedBopla: buildHardenedBoplaBlueprintBrowser(),
  };
}
