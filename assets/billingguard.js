import { validateLicenseKeyFormat } from "./checkout.js";

export function isBillingGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-BG-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const LIVE_KEY_RE = /\b(?:sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{20,})\b/;
const FLOAT_CENT_RE = /(?:\b(?:price|amount|total|usd|dollars|subtotal)\s*\*\s*100\b|100\s*\*\s*\b(?:price|amount|total|usd)\b)/i;
const SAFE_ROUND_RE = /(?:Math\.round|Decimal\(|dollarsToMinorUnits|parseUnits|BigInt)/i;
const CLIENT_AMOUNT_RE =
  /(?:req\.body|body|request\.json\(\)|payload|params)\s*(?:\.\s*(?:price|amount|unit_amount|total)|\[\s*['"](?:price|amount|unit_amount|total)['"]\s*\])/i;
const MUTATION_CALL_RE = /\b(?:paymentIntents|subscriptions|refunds|charges|transfers|payouts|invoices|sessions)\s*\.\s*create\s*\(/i;
const IDEMPOTENCY_RE = /\b(?:idempotencyKey|idempotency_key|Idempotency-Key)\b/;
const WEBHOOK_HANDLER_RE = /(?:webhook|checkout\.session\.completed|invoice\.paid|invoice\.payment_succeeded|customer\.subscription)/i;
const SIG_VERIFY_RE = /(?:constructEvent|construct_event|Webhook\.construct_event|verifyHeader|hmac\.compare_digest)/i;
const DEDUP_EVENT_RE = /(?:ON\s+CONFLICT\s*\(\s*event_id\s*\)|stripe_webhook_events|processed_events|idempotency_store|SETNX)/i;

export function buildHardenedBillingBlueprintBrowser() {
  return `// 1. Exact String-to-Cents Helper (zero IEEE-754 19.99 * 100 = 1998.9999999999998 bugs)
export function dollarsToMinorUnits(decimalString) {
  const [whole, frac = ""] = String(decimalString).trim().split(".");
  return Number.parseInt(whole, 10) * 100 + Number.parseInt((frac + "00").slice(0, 2), 10);
}

// 2. Raw-Body Stripe-Signature Verification + PostgreSQL event_id Deduplication
export async function handleStripeWebhook(rawBodyBuffer, sigHeader, db, stripe) {
  const event = stripe.webhooks.constructEvent(rawBodyBuffer, sigHeader, process.env.STRIPE_WEBHOOK_SECRET);
  const res = await db.query(
    "INSERT INTO stripe_webhook_events (event_id, event_type, stripe_created) VALUES ($1, $2, to_timestamp($3)) ON CONFLICT (event_id) DO NOTHING RETURNING event_id",
    [event.id, event.type, event.created]
  );
  if (res.rowCount === 0) return { duplicate: true, eventId: event.id };
  return { duplicate: false, event };
}`;
}

export function auditBillingCodeBrowser(rawText, { monthlyVolumeUsd = 25000, monthlyTxCount = 800 } = {}) {
  const lines = String(rawText || "")
    .split(/\r?\n/)
    .filter((ln) => {
      const s = ln.trim();
      return !s.startsWith("//") && !s.startsWith("#");
    });
  const activeCode = lines.join("\n");
  const vol = Math.max(1000, Number(monthlyVolumeUsd) || 25000);
  const tx = Math.max(10, Number(monthlyTxCount) || 800);
  const findings = [];
  let annualLeakUsd = 0;

  if (LIVE_KEY_RE.test(activeCode)) {
    annualLeakUsd += vol * 1.5;
    findings.push({
      ruleId: "BG_HARDCODED_LIVE_SECRET_KEY",
      severity: "critical",
      title: "Hardcoded live payment secret (`sk_live_*` / `rk_live_*` / `whsec_*`) committed in code",
      remediation: "Rotate the live key immediately and load `process.env.STRIPE_SECRET_KEY` from secret manager.",
    });
  }

  if (CLIENT_AMOUNT_RE.test(activeCode)) {
    annualLeakUsd += vol * 0.6;
    findings.push({
      ruleId: "BG_CLIENT_CONTROLLED_PRICE_TAMPERING",
      severity: "critical",
      title: "Client-controlled `amount` / `price` read directly from request JSON",
      remediation: "Accept only an immutable `planSlug` and map to a server-side Stripe `price_...` catalog ID.",
    });
  }

  if (WEBHOOK_HANDLER_RE.test(activeCode) && !SIG_VERIFY_RE.test(activeCode)) {
    annualLeakUsd += vol * 0.85;
    findings.push({
      ruleId: "BG_MISSING_WEBHOOK_HMAC_VERIFICATION",
      severity: "critical",
      title: "Webhook route skips raw-body `Stripe-Signature` verification (`constructEvent`)",
      remediation: "Verify `stripe.webhooks.constructEvent(rawBodyBuffer, sig, STRIPE_WEBHOOK_SECRET)` before trusting events.",
    });
  }

  if (MUTATION_CALL_RE.test(activeCode) && !IDEMPOTENCY_RE.test(activeCode)) {
    annualLeakUsd += tx * 12 * 0.008 * 15 + vol * 12 * 0.004;
    findings.push({
      ruleId: "BG_MISSING_IDEMPOTENCY_KEY_DOUBLE_CHARGE",
      severity: "high",
      title: "Payment mutation `.create(...)` omits `idempotencyKey` (double-charge + $15 chargeback risk)",
      remediation: "Pass `{ idempotencyKey: `checkout:${userId}:${orderUuid}` }` on every Stripe `.create()` call.",
    });
  }

  if (WEBHOOK_HANDLER_RE.test(activeCode) && !DEDUP_EVENT_RE.test(activeCode)) {
    annualLeakUsd += vol * 12 * 0.005;
    findings.push({
      ruleId: "BG_WEBHOOK_REPLAY_WITHOUT_EVENT_DEDUP",
      severity: "high",
      title: "Webhook handler lacks `event.id` idempotency table (`ON CONFLICT (event_id) DO NOTHING`)",
      remediation: "Record `event.id` as a PRIMARY KEY inside the entitlement DB transaction to block 72h retry duplicates.",
    });
  }

  if (FLOAT_CENT_RE.test(activeCode) && !SAFE_ROUND_RE.test(activeCode)) {
    annualLeakUsd += tx * 12 * 0.12;
    findings.push({
      ruleId: "BG_IEEE754_FLOAT_CENT_MULTIPLICATION",
      severity: "medium",
      title: "Floating-point `* 100` currency math (`19.99 * 100 === 1998.9999999999998`) crashes integer `amount`",
      remediation: "Convert decimal strings via `dollarsToMinorUnits()` or Python `Decimal`.",
    });
  }

  const weights = { critical: 28, high: 16, medium: 10 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 8), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 95 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    estimatedAnnualLeakUsd: Number(annualLeakUsd.toFixed(2)),
    findings,
    hardenedBlueprint: buildHardenedBillingBlueprintBrowser(),
  };
}
