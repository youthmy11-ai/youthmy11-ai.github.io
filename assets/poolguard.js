import { validateLicenseKeyFormat } from "./checkout.js";

export function isPoolGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-PB-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const REPLICAS_RE = /(?:app_replicas|replicas|max_instances)\s*[:=]\s*(\d+)/i;
const CONN_LIMIT_RE = /(?:connection_limit|pool_size|max_pool_size)\s*[:=]\s*(\d+)/i;
const MAX_CONN_RE = /max_connections\s*[:=]\s*(\d+)/i;
const POOL_MODE_RE = /pool_mode\s*[:=]\s*(\w+)/i;
const IDLE_TX_RE = /idle_in_transaction_session_timeout\s*[:=]\s*(\d+)/i;
const QUERY_WAIT_RE = /query_wait_timeout\s*[:=]\s*(\d+)/i;
const BOUNCER_URL_RE = /postgres(?:ql)?:\/\/[^\s"']+(?::6432|:6543|pgbouncer|pooler)[^\s"']*/i;

export function buildHardenedPoolBlueprintBrowser(maxConnections = 200) {
  const maxC = Math.max(200, Number(maxConnections) || 200);
  const safeDefault = Math.max(10, Math.floor(maxC * 0.2));
  return `# Hardened PgBouncer Transaction-Pool + Serverless Prisma URL Blueprint
app_replicas = 40
connection_limit = 2
default_pool_size = ${safeDefault}
max_connections = ${maxC}
pool_mode = transaction
idle_in_transaction_session_timeout = 15000
query_wait_timeout = 5
DATABASE_URL="postgresql://app:\${DB_PASS}@pgbouncer.internal:6432/prod?pgbouncer=true&connection_limit=2&pool_timeout=10&connect_timeout=5"`;
}

export function auditPoolConfigBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => {
      const s = ln.trim();
      return !s.startsWith("#") && !s.startsWith(";");
    })
    .join("\n");

  const findings = [];
  const mRep = REPLICAS_RE.exec(active);
  const mLim = CONN_LIMIT_RE.exec(active);
  const mMax = MAX_CONN_RE.exec(active);
  const replicas = mRep ? parseInt(mRep[1], 10) : 20;
  const connLimit = mLim ? parseInt(mLim[1], 10) : 5;
  const maxConn = mMax ? parseInt(mMax[1], 10) : 100;
  const peakDemand = replicas * connLimit;

  if (peakDemand > Math.floor(maxConn * 0.85)) {
    findings.push({
      ruleId: "PB_CONNECTION_POOL_EXHAUSTS_MAX_CONNECTIONS",
      severity: "critical",
      title: `Peak client demand (\`${replicas} replicas x ${connLimit} = ${peakDemand}\`) exceeds 85% of Postgres \`max_connections=${maxConn}\` — triggers \`FATAL: remaining connection slots are reserved\`!`,
      remediation: "Route workers through PgBouncer `transaction` mode and cap per-instance `connection_limit=1..2`.",
    });
  }

  const mMode = POOL_MODE_RE.exec(active);
  if (mMode && mMode[1].toLowerCase() === "session") {
    findings.push({
      ruleId: "PB_SESSION_POOL_MODE_DEFEATS_MULTIPLEXING",
      severity: "high",
      title: "`pool_mode = session` pins 1 backend Postgres process per idle client socket — breaks serverless connection multiplexing",
      remediation: "Switch PgBouncer / Supavisor to `pool_mode = transaction`.",
    });
  }

  const mUrl = BOUNCER_URL_RE.exec(active);
  if (mUrl && !mUrl[0].toLowerCase().includes("pgbouncer=true")) {
    findings.push({
      ruleId: "PB_MISSING_PGBOUNCER_PREPARED_STATEMENT_FLAG",
      severity: "critical",
      title: "Pooler `DATABASE_URL` (`:6432`/`:6543`) omits `?pgbouncer=true` — crashes Prisma/ORM queries with `42P05: prepared statement \"s0\" already exists`!",
      remediation: "Append `?pgbouncer=true&connection_limit=2&connect_timeout=5` to pooled `DATABASE_URL`s.",
    });
  }

  const mIdle = IDLE_TX_RE.exec(active);
  if (mIdle && parseInt(mIdle[1], 10) === 0) {
    findings.push({
      ruleId: "PB_ZERO_IDLE_IN_TRANSACTION_TIMEOUT_BLOCKS_VACUUM",
      severity: "high",
      title: "`idle_in_transaction_session_timeout = 0` allows stalled transactions to hold row locks & block `autovacuum` forever!",
      remediation: "Set `idle_in_transaction_session_timeout = 15000` (15s) on OLTP roles.",
    });
  }

  const mWait = QUERY_WAIT_RE.exec(active);
  if (mWait && parseInt(mWait[1], 10) === 0) {
    findings.push({
      ruleId: "PB_UNBOUNDED_QUERY_WAIT_QUEUE_PILEUP",
      severity: "medium",
      title: "`query_wait_timeout = 0` queues saturated pool requests indefinitely instead of fast-failing",
      remediation: "Set `query_wait_timeout = 5` (seconds) in `pgbouncer.ini`.",
    });
  }

  const weights = { critical: 35, high: 18, medium: 10 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    peakClientConnections: peakDemand,
    maxConnections: maxConn,
    findings,
    hardenedPool: buildHardenedPoolBlueprintBrowser(Math.max(200, maxConn)),
  };
}
