import { validateLicenseKeyFormat } from "./checkout.js";

export function isOtelGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-OT-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const HIGH_CARD_LABELS = [
  "user_id",
  "userid",
  "customer_id",
  "order_id",
  "request_id",
  "trace_id",
  "span_id",
  "session_id",
  "uuid",
  "client_ip",
  "email",
];

export function buildHardenedOtelCollectorYamlBrowser() {
  return `# OtelGuard Hardened OpenTelemetry Collector Config (Zero OOM + PII Redacted)
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317

processors:
  memory_limiter:
    check_interval: 1s
    limit_mib: 512
    spike_limit_mib: 128
  attributes/redact_pii:
    actions:
      - key: http.request.header.authorization
        action: delete
      - key: http.request.header.cookie
        action: delete
      - key: user.email
        action: hash
  probabilistic_sampler:
    sampling_percentage: 10
  batch:
    timeout: 5s
    send_batch_size: 1024

service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [memory_limiter, attributes/redact_pii, probabilistic_sampler, batch]
      exporters: [otlp]`;
}

export function auditOtelConfigBrowser(rawText) {
  const text = String(rawText || "");
  const findings = [];

  const nonRedact = text.replace(/attributes\/redact_pii:[\s\S]*?(?=\n  \w+:|\nservice:|$)/g, "");
  const hitLabels = HIGH_CARD_LABELS.filter((lbl) => new RegExp(`\\b${lbl}\\b`, "i").test(nonRedact));
  if (hitLabels.length > 0) {
    findings.push({
      ruleId: "OTEL_UNBOUNDED_HIGH_CARDINALITY_LABEL",
      severity: "critical",
      title: `Unbounded high-cardinality metric/dimension key(s) detected: ${hitLabels.slice(0, 4).join(", ")} (explodes Datadog/Prometheus active time-series by 100,000x!)`,
      remediation: "Move high-cardinality IDs strictly to sampled Trace Spans/Logs; never attach user_id/request_id to Counter/Histogram metric labels.",
    });
  }

  if (/0\.0\.0\.0:(?:4317|4318)/.test(text)) {
    findings.push({
      ruleId: "OTEL_PUBLIC_OTLP_RECEIVER_BIND",
      severity: "high",
      title: "OTLP receiver binds to 0.0.0.0:4317/4318 without mTLS (allows unauthenticated trace/metric spoofing)",
      remediation: "Bind OTLP receivers to 127.0.0.1 / pod IP or enforce TLS client_ca_file.",
    });
  }

  if (text.includes("service:") && !text.includes("memory_limiter")) {
    findings.push({
      ruleId: "OTEL_MISSING_MEMORY_LIMITER",
      severity: "critical",
      title: "OpenTelemetry Collector pipeline omits 'memory_limiter' processor (traffic spikes cause Collector OOM crashes)",
      remediation: "Place 'memory_limiter' as the very first processor in every traces/metrics/logs pipeline.",
    });
  }

  if (/http\.request\.header\.(?:authorization|cookie)|db\.statement.*SELECT.*email/i.test(text) && !text.includes("action: delete")) {
    findings.push({
      ruleId: "OTEL_UNREDACTED_AUTH_OR_PII_SPAN_ATTR",
      severity: "critical",
      title: "Authorization/Cookie headers or raw PII captured in spans without 'action: delete' redaction processor",
      remediation: "Add 'attributes/redact_pii' processor deleting authorization & cookie span attributes before export.",
    });
  }

  if (text.includes("traces:") && !text.includes("sampler") && !text.includes("tail_sampling")) {
    findings.push({
      ruleId: "OTEL_100_PERCENT_UNBOUNDED_TRACE_INGEST",
      severity: "medium",
      title: "Traces pipeline has no head or tail sampling processor (100% trace ingestion causes observability bill shock)",
      remediation: "Configure probabilistic_sampler (e.g., 10%) or tail_sampling keeping 100% of errors + p99 slow traces.",
    });
  }

  const hasUnsampled = findings.some((f) => f.ruleId === "OTEL_100_PERCENT_UNBOUNDED_TRACE_INGEST");
  const estimatedMonthlyWasteUsd = hitLabels.length * 1250 + (hasUnsampled ? 600 : 0);
  const weights = { critical: 35, high: 18, medium: 10 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    estimatedMonthlyWasteUsd,
    findings,
    hardenedCollectorYaml: buildHardenedOtelCollectorYamlBrowser(),
  };
}
