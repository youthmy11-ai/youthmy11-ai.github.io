import { validateLicenseKeyFormat } from "./checkout.js";

export function isKafkaPulsePro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-KP-") || upper.startsWith("FS-PRO-BUNDLE-");
}

function parseKvOrJson(raw) {
  const txt = String(raw || "").trim();
  if (txt.startsWith("{")) {
    const obj = JSON.parse(txt);
    const out = {};
    for (const [k, v] of Object.entries(obj)) out[String(k)] = String(v);
    return out;
  }
  const out = {};
  for (const ln of txt.split(/\r?\n/)) {
    const s = ln.trim();
    if (!s || s.startsWith("#")) continue;
    const eq = s.indexOf("=");
    const col = s.indexOf(":");
    const idx = eq > 0 ? eq : col;
    if (idx > 0) out[s.slice(0, idx).trim()] = s.slice(idx + 1).trim();
  }
  return out;
}

export function auditKafkaStreamConfigBrowser(rawConf) {
  const cfg = parseKvOrJson(rawConf);
  const findings = [];

  const acks = (cfg.acks || "1").toLowerCase();
  const enableIdemp = (cfg["enable.idempotence"] || "false").toLowerCase() === "true";
  const repFactor = Number.parseInt(cfg["replication.factor"] || "1", 10) || 1;
  const minIsr = Number.parseInt(cfg["min.insync.replicas"] || "1", 10) || 1;
  const partitions = Number.parseInt(cfg["num.partitions"] || cfg.partitions || "6", 10) || 6;
  const consumers = Number.parseInt(cfg["consumer.instances"] || cfg.consumers || "6", 10) || 6;
  const maxPollRec = Number.parseInt(cfg["max.poll.records"] || "500", 10) || 500;
  const maxPollMs = Number.parseInt(cfg["max.poll.interval.ms"] || "300000", 10) || 300000;
  const p99HandlerMs = Number.parseInt(cfg["handler.p99.ms"] || "250", 10) || 250;
  const targetMsgSec = Number.parseFloat(cfg["target.msg.per.sec"] || "2000") || 2000;
  const dlqTopic = cfg["dlq.topic"] || "";

  if (!["all", "-1"].includes(acks) || !enableIdemp) {
    findings.push({
      ruleId: "KAFKA_WEAK_PRODUCER_DURABILITY",
      severity: "critical",
      title: `Producer uses acks=${acks}, enable.idempotence=${enableIdemp} (risks silent message loss or duplicate writes on broker failover)`,
      remediation: "Set acks=all and enable.idempotence=true on all production producers.",
    });
  }

  if (repFactor < 3 || minIsr < 2) {
    findings.push({
      ruleId: "KAFKA_INSUFFICIENT_ISR_QUORUM",
      severity: "critical",
      title: `replication.factor=${repFactor}, min.insync.replicas=${minIsr} allows single-broker disk loss to lose committed records`,
      remediation: "Configure replication.factor=3 and min.insync.replicas=2.",
    });
  }

  const worstBatchMs = maxPollRec * p99HandlerMs;
  if (worstBatchMs >= Math.floor(maxPollMs * 0.8)) {
    const safeRec = Math.max(10, Math.floor((maxPollMs * 0.5) / Math.max(1, p99HandlerMs)));
    findings.push({
      ruleId: "KAFKA_REBALANCE_STORM_TRAP",
      severity: "critical",
      title: `Worst-case poll batch (${maxPollRec} * ${p99HandlerMs}ms = ${worstBatchMs}ms) exceeds 80% of max.poll.interval.ms (${maxPollMs}ms) — triggers endless ConsumerGroup rebalance storms!`,
      remediation: `Lower max.poll.records to <= ${safeRec} or raise max.poll.interval.ms.`,
    });
  }

  const singleConsumerCap = 1000 / Math.max(1, p99HandlerMs);
  const recommendedPartitions = Math.max(6, Math.ceil((targetMsgSec / singleConsumerCap) * 1.3));
  if (consumers > partitions) {
    findings.push({
      ruleId: "KAFKA_IDLE_CONSUMERS_EXCEED_PARTITIONS",
      severity: "high",
      title: `consumer.instances (${consumers}) > partitions (${partitions}): ${consumers - partitions} consumer pods sit 100% idle!`,
      remediation: `Increase topic partitions to >= ${Math.max(consumers, recommendedPartitions)} so every consumer receives work.`,
    });
  }

  if (!dlqTopic) {
    findings.push({
      ruleId: "KAFKA_MISSING_DLQ_POLICY",
      severity: "high",
      title: "No Dead-Letter Topic (dlq.topic) configured — a single malformed poison-pill payload blocks the partition!",
      remediation: "Configure bounded exponential backoff (3 retries) routing poison records to '<topic>.dlq'.",
    });
  }

  const safePollRecords = Math.max(10, Math.min(100, Math.floor((300000 * 0.4) / Math.max(1, p99HandlerMs))));
  const hardenedProperties = `# KafkaPulse Hardened Producer + Consumer + Topic Spec
acks=all
enable.idempotence=true
replication.factor=3
min.insync.replicas=2
num.partitions=${recommendedPartitions}
consumer.instances=${recommendedPartitions}
max.poll.records=${safePollRecords}
max.poll.interval.ms=300000
partition.assignment.strategy=org.apache.kafka.clients.consumer.CooperativeStickyAssignor
dlq.topic=events.orders.dlq`;

  const weights = { critical: 32, high: 18, medium: 10 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    worstBatchMs,
    recommendedPartitions,
    findings,
    hardenedProperties,
  };
}
