import { validateLicenseKeyFormat } from "./checkout.js";

export function isNextGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-NX-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const USE_SERVER_DIRECTIVE_RE = /["']use server["']/i;
const SERVER_AUTH_GUARD_RE = /(?:verifySession|getServerSession|\bauth\s*\(|requireSession|currentUser\s*\()/i;
const ZOD_VALIDATION_RE = /\.(?:safeParse|parse)\s*\(/i;
const NEXT_PUBLIC_SECRET_RE = /NEXT_PUBLIC_[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|DATABASE_URL|WEBHOOK_KEY|PASSWORD)/i;
const WILDCARD_IMAGE_HOST_RE = /remotePatterns[\s\S]{0,160}?hostname\s*:\s*["']\*{1,2}["']/i;

export function buildHardenedNextBlueprintBrowser() {
  return `// Hardened Next.js App Router Server Action (server-only + verifySession + Zod + pinned CDN)
"use server";
import "server-only";
import { z } from "zod";
import { verifySession } from "@/lib/dal";

const UpdatePlanSchema = z.object({ plan: z.enum(["starter", "pro"]) }).strict();

export async function updatePlanAction(formData: FormData) {
  const session = await verifySession();
  if (!session?.userId) throw new Error("UNAUTHORIZED");
  const parsed = UpdatePlanSchema.parse({ plan: formData.get("plan") });
  await prisma.subscription.update({
    where: { userId: session.userId },
    data: { plan: parsed.plan },
  });
}

export default {
  images: { remotePatterns: [{ protocol: "https", hostname: "cdn.acme.io", pathname: "/avatars/**" }] },
};`;
}

export function auditNextCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];
  const hasUseServer = USE_SERVER_DIRECTIVE_RE.test(active);

  if (hasUseServer && !SERVER_AUTH_GUARD_RE.test(active)) {
    findings.push({
      ruleId: "NX_SERVER_ACTION_MISSING_DAL_SESSION_AUTH",
      severity: "critical",
      title: "Public HTTP POST `\"use server\"` Server Action mutates state without DAL `verifySession()`/`auth()` check!",
      remediation: "Enforce `verifySession()` inside every Server Action and bind `userId` from session, never `formData`.",
    });
  }

  if (NEXT_PUBLIC_SECRET_RE.test(active)) {
    findings.push({
      ruleId: "NX_CLIENT_BUNDLE_NEXT_PUBLIC_SECRET_EXPOSURE",
      severity: "critical",
      title: "`NEXT_PUBLIC_*` variable inline-bundles a server secret, `service_role` key, or private key into browser JS!",
      remediation: "Remove the `NEXT_PUBLIC_` prefix immediately, rotate the leaked credential, and import `\"server-only\"`.",
    });
  }

  if (WILDCARD_IMAGE_HOST_RE.test(active)) {
    findings.push({
      ruleId: "NX_WILDCARD_IMAGE_REMOTE_PATTERNS_SSRF_DOS",
      severity: "high",
      title: "`next.config` `images.remotePatterns` allows `hostname: \"**\"`, turning `/_next/image` into an open SSRF & CPU-DoS proxy!",
      remediation: "Pin `images.remotePatterns` to exact owned CDN hostnames and pathnames.",
    });
  }

  if (hasUseServer && active.includes("formData.get(") && !ZOD_VALIDATION_RE.test(active)) {
    findings.push({
      ruleId: "NX_UNVALIDATED_SERVER_ACTION_FORMDATA",
      severity: "medium",
      title: "Server Action consumes raw `formData.get()` fields without strict Zod `.parse()` validation!",
      remediation: "Validate all Server Action inputs with a strict Zod schema (`.strict()`) before database mutations.",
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
    hardenedNext: buildHardenedNextBlueprintBrowser(),
  };
}
