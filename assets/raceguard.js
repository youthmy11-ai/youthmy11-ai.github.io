import { validateLicenseKeyFormat } from "./checkout.js";

export function isRaceGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-RC-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const TOCTOU_BALANCE_COMPUTE_RE = /(?:balance\w*|credits\w*|points\w*|stock\w*)\s*:\s*\w+\.(?:balance\w*|credits\w*|points\w*|stock\w*)\s*-\s*/i;
const NON_ATOMIC_COUPON_CHECK_RE = /if\s*\(\s*!?\s*\w+\.(?:redeemed|isUsed|used|claimed)\b|if\s*\(\s*\w+\.(?:uses|usageCount)\s*<\s*/i;
const EXTERNAL_PAYOUT_CALL_RE = /(?:stripe\.(?:transfers|payouts|refunds)\.create|sendTransaction\s*\(|transferSplTokens\s*\()/i;
const READ_THEN_WRITE_WITHOUT_LOCK_RE = /findUnique\s*\([\s\S]{0,420}?\.update\s*\(/i;

export function buildHardenedRaceBlueprintBrowser() {
  return `// Hardened Atomic Conditional SQL Decrement + Single-Statement Coupon Claim + Idempotency Ledger Lock
export async function withdrawAndRedeemAtomically(prisma, stripe, userId, amountCents, idempotencyKey, promoCode) {
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw\`
      INSERT INTO payout_idempotency_locks (idempotency_key, user_id, created_at)
      VALUES (\${idempotencyKey}, \${userId}, NOW())
    \`;

    const debited = await tx.wallet.updateMany({
      where: { userId, balanceCents: { gte: amountCents }, version: { gte: 0 } },
      data: { balanceCents: { decrement: amountCents }, version: { increment: 1 } },
    });
    if (debited.count !== 1) throw new Error("INSUFFICIENT_FUNDS_OR_CONCURRENT_RACE");

    if (promoCode) {
      const claimed = await tx.coupon.updateMany({
        where: { code: promoCode, redeemed: false },
        data: { redeemed: true, redeemedBy: userId },
      });
      if (claimed.count !== 1) throw new Error("COUPON_ALREADY_REDEEMED");
    }

    return stripe.transfers.create(
      { amount: amountCents, currency: "usd", destination: "acct_verified" },
      { idempotencyKey }
    );
  });
}`;
}

export function auditRaceCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (TOCTOU_BALANCE_COMPUTE_RE.test(active)) {
    findings.push({
      ruleId: "RC_CHECK_THEN_ACT_BALANCE_DOUBLE_SPEND",
      severity: "critical",
      title: "In-memory balance subtraction (`wallet.balance - amount`) after prior `SELECT`/`findUnique` — 20 parallel HTTP/2 requests drain 20x the balance (TOCTOU double-spend)!",
      remediation: "Execute an atomic conditional SQL/ORM decrement (`updateMany({ where: { userId, balanceCents: { gte: amount } }, data: { balanceCents: { decrement: amount } } })`) and verify `count === 1`.",
    });
  }

  if (NON_ATOMIC_COUPON_CHECK_RE.test(active)) {
    findings.push({
      ruleId: "RC_COUPON_OR_REWARD_NON_ATOMIC_REDEMPTION",
      severity: "critical",
      title: "Check-then-act `if (!promo.redeemed)` before `update()` — single-packet race redeems one-time gift cards, referral bonuses & coupons dozens of times!",
      remediation: "Claim vouchers in one atomic statement (`updateMany({ where: { code, redeemed: false }, data: { redeemed: true } })`) plus a unique `(coupon_id, user_id)` index.",
    });
  }

  if (EXTERNAL_PAYOUT_CALL_RE.test(active) && !active.includes("idempotencyKey") && !active.includes("idempotency_key")) {
    findings.push({
      ruleId: "RC_MISSING_IDEMPOTENCY_LOCK_ON_PAYOUT",
      severity: "high",
      title: "External money/token transfer (`stripe.transfers.create` / `payouts.create` / `sendTransaction`) executed without a unique idempotency lock!",
      remediation: "Insert a unique `idempotency_key` lock row inside the DB transaction first and pass `{ idempotencyKey }` to Stripe / payment rails.",
    });
  }

  if (
    READ_THEN_WRITE_WITHOUT_LOCK_RE.test(active) &&
    !active.toUpperCase().includes("FOR UPDATE") &&
    !active.includes("version")
  ) {
    findings.push({
      ruleId: "RC_READ_MODIFY_WRITE_WITHOUT_ROW_LOCK_OR_CAS",
      severity: "high",
      title: "Read-modify-write (`findUnique` -> `update`) without `SELECT ... FOR UPDATE` or optimistic `version` CAS guard — concurrent requests silently overwrite updates!",
      remediation: "Lock rows via `SELECT ... FOR UPDATE` inside a transaction or enforce optimistic concurrency (`version: currentVersion` + `increment: 1`).",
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
    hardenedRace: buildHardenedRaceBlueprintBrowser(),
  };
}
