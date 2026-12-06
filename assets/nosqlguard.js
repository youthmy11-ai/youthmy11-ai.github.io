import { validateLicenseKeyFormat } from "./checkout.js";

export function isNosqlGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-NS-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const OPERATOR_INJECTION_RE = /\b(?:findOne|find|deleteMany|updateMany)\s*\(\s*\{[^}]*:\s*(?:req\.(?:body|query|params)\.[A-Za-z0-9_]+)\b/i;
const WHERE_JS_RE = /(?:\$where\b|\$function\b|\.mapReduce\s*\()/i;
const UNESCAPED_REGEX_RE = /(?:\$regex\s*:\s*req\.(?:query|body|params)|new\s+RegExp\s*\(\s*req\.(?:query|body|params))/i;
const MASS_ASSIGN_UPDATE_RE = /\b(?:findByIdAndUpdate|findOneAndUpdate|updateOne|updateMany)\s*\([^,]+,\s*req\.body\b/i;

export function buildHardenedNosqlBlueprintBrowser() {
  return `// Hardened MongoDB / Mongoose Handler (Strict Zod Primitive Coercion + sanitizeFilter + Explicit $set)
import { z } from "zod";
import mongoose from "mongoose";

mongoose.set("sanitizeFilter", true);
const LoginSchema = z.object({ email: z.string().email(), password: z.string().min(12) }).strict();

app.post("/api/login", async (req, res) => {
  const { email, password } = LoginSchema.parse(req.body);
  const user = await User.findOne({ email: { $eq: email } }).lean();
  if (!user || !(await verifyArgon2(user.passwordHash, password))) {
    return res.status(401).json({ error: "Invalid credentials" });
  }
  await User.findByIdAndUpdate(user._id, { $set: { lastLoginAt: new Date() } });
  res.json({ ok: true });
});`;
}

export function auditNosqlCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?<!:)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (OPERATOR_INJECTION_RE.test(active)) {
    findings.push({
      ruleId: "NS_OPERATOR_OBJECT_INJECTION_BYPASS",
      severity: "critical",
      title: "Raw `req.body.*` / `req.query.*` passed directly into MongoDB filter — `{ '$ne': null }` / `{ '$gt': '' }` authentication bypass!",
      remediation: "Validate inputs as scalar strings via `.strict()` Zod schemas, wrap with `{ $eq: value }`, and enable `mongoose.set('sanitizeFilter', true)`.",
    });
  }

  if (WHERE_JS_RE.test(active)) {
    findings.push({
      ruleId: "NS_WHERE_OR_MAPREDUCE_JS_EXECUTION",
      severity: "critical",
      title: "MongoDB `$where` / `$function` / `mapReduce` server-side JavaScript evaluation detected — arbitrary JS injection & DB lockup!",
      remediation: "Replace `$where` scripts with native indexed BSON query operators and disable server-side JS (`--noscripting`).",
    });
  }

  if (UNESCAPED_REGEX_RE.test(active)) {
    findings.push({
      ruleId: "NS_UNANCHORED_REGEX_COLLSCAN_DOS",
      severity: "high",
      title: "Unescaped user input passed to `$regex` / `new RegExp()` — triggers catastrophic ReDoS and unindexed full-collection `COLLSCAN`!",
      remediation: "Escape regex metacharacters, anchor prefixes (`^...`), or use MongoDB Atlas Search / `$text` indexes.",
    });
  }

  if (MASS_ASSIGN_UPDATE_RE.test(active)) {
    findings.push({
      ruleId: "NS_MASS_ASSIGNMENT_UNFILTERED_UPDATE",
      severity: "high",
      title: "Unfiltered `req.body` passed directly to `findByIdAndUpdate` / `updateOne` — allows `role: 'admin'` mass assignment & `$rename` tampering!",
      remediation: "Explicitly pick allowed fields inside `{ $set: { displayName } }` after strict schema validation.",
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
    hardenedNosql: buildHardenedNosqlBlueprintBrowser(),
  };
}
