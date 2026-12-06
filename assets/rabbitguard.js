import { validateLicenseKeyFormat } from "./checkout.js";

export function isRabbitGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-MQ-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const GUEST_OR_OPEN_MGMT_RE = /(?:loopback_users\.guest\s*=\s*false|amqp:\/\/guest:guest@|management\.tcp\.ip\s*=\s*0\.0\.0\.0)/i;
const NOACK_TRUE_RE = /(?:\bnoAck\s*:\s*true\b|\bauto_ack\s*=\s*True\b)/i;
const CONSUME_CALL_RE = /(?:\.consume\s*\(|basic_consume\s*\()/i;
const PREFETCH_GUARD_RE = /(?:\.prefetch\s*\(|basic_qos\s*\([^\)]*prefetch_count)/i;
const ASSERT_QUEUE_RE = /(?:assertQueue\s*\(|queue_declare\s*\()/i;
const DLX_AND_CAP_GUARD_RE = /x-dead-letter-exchange/i;

export function buildHardenedRabbitBlueprintBrowser() {
  return `// Hardened RabbitMQ / AMQP Consumer: Manual Ack + Bounded Prefetch QoS + Quorum Queue DLX & Delivery Cap
// rabbitmq.conf: loopback_users.guest = true | management.tcp.ip = 127.0.0.1
import amqp from "amqplib";

export async function startBillingWorker(amqpTlsUrl: string) {
  const conn = await amqp.connect(amqpTlsUrl);
  const ch = await conn.createConfirmChannel();
  await ch.prefetch(10);
  await ch.assertQueue("billing.payouts", {
    durable: true,
    arguments: {
      "x-queue-type": "quorum",
      "x-delivery-limit": 5,
      "x-max-length": 100000,
      "x-dead-letter-exchange": "billing.dlx",
    },
  });
  await ch.consume("billing.payouts", async (msg) => {
    if (!msg) return;
    try {
      await processStripePayout(JSON.parse(msg.content.toString()));
      ch.ack(msg);
    } catch {
      ch.nack(msg, false, false);
    }
  }, { noAck: false });
}`;
}

export function auditRabbitCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (GUEST_OR_OPEN_MGMT_RE.test(raw)) {
    findings.push({
      ruleId: "MQ_GUEST_REMOTE_LOGIN_OR_PUBLIC_MANAGEMENT_API",
      severity: "critical",
      title: "RabbitMQ enables remote `guest:guest` credentials or binds Management UI `0.0.0.0:15672` publicly!",
      remediation: "Keep `loopback_users.guest = true`, provision scoped vhost users over `amqps://`, and bind `:15672` to `127.0.0.1`.",
    });
  }

  if (NOACK_TRUE_RE.test(raw)) {
    findings.push({
      ruleId: "MQ_NOACK_AUTO_ACK_SILENT_MESSAGE_LOSS",
      severity: "critical",
      title: "Consumer sets `noAck: true` / `auto_ack=True` — broker deletes messages before handler finishes, losing jobs on crash!",
      remediation: "Set `noAck: false` (manual ack) and call `ch.ack(msg)` only after downstream DB/payment commit succeeds.",
    });
  }

  if (CONSUME_CALL_RE.test(raw) && !PREFETCH_GUARD_RE.test(raw)) {
    findings.push({
      ruleId: "MQ_MISSING_PREFETCH_QOS_UNBOUNDED_CONSUMER_OOM",
      severity: "high",
      title: "AMQP consumer omits `channel.prefetch(N)` / `basic_qos` — queue backlog floods entire unacked buffer into pod RAM!",
      remediation: "Configure `channel.prefetch(10..50)` before `.consume()` to bound concurrent in-memory deliveries per worker.",
    });
  }

  if (ASSERT_QUEUE_RE.test(raw) && !DLX_AND_CAP_GUARD_RE.test(raw)) {
    findings.push({
      ruleId: "MQ_QUEUE_MISSING_DLX_AND_DELIVERY_LIMIT",
      severity: "medium",
      title: "Durable queue declared without `x-dead-letter-exchange` / quorum `x-delivery-limit` poison-message isolation!",
      remediation: "Declare quorum queues with `x-dead-letter-exchange`, `x-delivery-limit`, and `x-max-length` backpressure caps.",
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
    safeBlueprint: buildHardenedRabbitBlueprintBrowser(),
  };
}
