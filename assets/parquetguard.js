import { validateLicenseKeyFormat } from "./checkout.js";

export function isParquetGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-PQ-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const SELECT_STAR_RE = /\bSELECT\s+\*\s+FROM\b/i;
const HIGH_CARD_PARTITION_RE =
  /PARTITION\s+BY\s*\(?[^;\n]*\b(?:user_id|tenant_id|customer_id|session_id|request_id|uuid|event_uuid|id)\b/i;
const BAD_ORDER_BY_UUID_FIRST_RE =
  /(?:ORDER\s+BY|CLUSTER\s+BY)\s*\(\s*(?:event_uuid|uuid|id|request_id|trace_id)\b/i;
const UNCOMPRESSED_PARQUET_RE = /COMPRESSION\s*['"= ]*(?:NONE|UNCOMPRESSED|GZIP)\b/i;
const HAS_SELECT_FROM_RE = /\bSELECT\b[\s\S]+?\bFROM\b/i;
const TIME_PREDICATE_RE =
  /\b(?:WHERE|PREWHERE)\b[\s\S]*?\b(?:created_at|timestamp|event_date|_PARTITIONDATE|_PARTITIONTIME|dt)\b/i;

export function buildOptimizedWarehouseSqlBrowser() {
  return `CREATE TABLE events_optimized (
  tenant_id   LowCardinality(String),
  event_type  LowCardinality(String),
  created_at  DateTime CODEC(Delta, ZSTD(3)),
  event_uuid  UUID CODEC(ZSTD(3)),
  payload     String CODEC(ZSTD(3))
) ENGINE = MergeTree()
PARTITION BY toYYYYMM(created_at)
ORDER BY (tenant_id, event_type, toStartOfHour(created_at));

SELECT tenant_id, event_type, count() AS cnt
FROM events_optimized
WHERE created_at >= now() - INTERVAL 7 DAY
  AND tenant_id = 'acme'
GROUP BY tenant_id, event_type;`;
}

export function auditWarehouseSqlBrowser(rawSql, { dailyQueryRuns = 1500, tableSizeTb = 2.0 } = {}) {
  const active = String(rawSql || "")
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("--"))
    .join("\n");
  const runs = Math.max(1, Number(dailyQueryRuns) || 1500);
  const tb = Math.max(0.05, Number(tableSizeTb) || 2.0);
  const findings = [];
  let monthlyWasteUsd = 0;

  if (HIGH_CARD_PARTITION_RE.test(active)) {
    monthlyWasteUsd += 450 + tb * 120;
    findings.push({
      ruleId: "PQ_SMALL_FILE_PARTITION_EXPLOSION",
      severity: "critical",
      title: "High-cardinality key (`tenant_id` / `user_id` / `uuid`) in `PARTITION BY` causes small-file & `Too many parts` crashes",
      remediation: "Partition strictly by coarse time (`toYYYYMM(created_at)`) and move `tenant_id` to leading `ORDER BY`.",
    });
  }

  if (SELECT_STAR_RE.test(active)) {
    monthlyWasteUsd += Math.min(18000, Number((runs * 30 * (tb * 0.02) * 0.85 * 6.25).toFixed(2)));
    findings.push({
      ruleId: "PQ_SELECT_STAR_COLUMNAR_SCAN_TAX",
      severity: "critical",
      title: "`SELECT *` disables Parquet / MergeTree column pruning and inflates BigQuery/Athena TB scan bills by 10x–40x",
      remediation: "Select only required columns so columnar readers skip large `payload` chunks.",
    });
  }

  if (BAD_ORDER_BY_UUID_FIRST_RE.test(active)) {
    monthlyWasteUsd += 320 + tb * 95;
    findings.push({
      ruleId: "PQ_HIGH_CARDINALITY_LEADING_SORT_KEY",
      severity: "high",
      title: "Random `uuid` / `id` placed first in `ORDER BY` / `CLUSTER BY` destroys sparse granule skipping & ZSTD compression",
      remediation: "Order from lowest to highest cardinality (`ORDER BY (tenant_id, event_type, toStartOfHour(created_at))`).",
    });
  }

  if (HAS_SELECT_FROM_RE.test(active) && !TIME_PREDICATE_RE.test(active)) {
    monthlyWasteUsd += 380;
    findings.push({
      ruleId: "PQ_UNBOUNDED_FULL_PARTITION_SCAN",
      severity: "high",
      title: "Analytical `SELECT` omits partition timestamp predicate (`WHERE created_at >= ...` or `_PARTITIONDATE`)",
      remediation: "Filter on the partition timestamp column to prevent full-history multi-TB scans.",
    });
  }

  if (UNCOMPRESSED_PARQUET_RE.test(active)) {
    monthlyWasteUsd += tb * 65;
    findings.push({
      ruleId: "PQ_SUBOPTIMAL_PARQUET_CODEC",
      severity: "medium",
      title: "Uncompressed or legacy `GZIP` Parquet codec wastes S3 I/O and storage",
      remediation: "Use `ZSTD(3)` + `LowCardinality(String)` dictionary encoding.",
    });
  }

  const weights = { critical: 35, high: 18, medium: 10 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    estimatedMonthlyWasteUsd: Number(monthlyWasteUsd.toFixed(2)),
    findings,
    optimizedSql: buildOptimizedWarehouseSqlBrowser(),
  };
}
