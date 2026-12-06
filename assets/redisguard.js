import { validateLicenseKeyFormat } from "./checkout.js";

export function isRedisGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-RG-") || upper.startsWith("FS-PRO-BUNDLE-");
}

function randomHex24() {
  const arr = new Uint8Array(24);
  if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
    globalThis.crypto.getRandomValues(arr);
  } else {
    for (let i = 0; i < arr.length; i++) arr[i] = (i * 37 + 19) & 0xff;
  }
  return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function buildHardenedRedisConfBrowser(workload = "queue") {
  const mode = workload === "cache" ? "cache" : "queue";
  const pol = mode === "queue" ? "noeviction" : "allkeys-lfu";
  const tok = randomHex24();
  return `# RedisGuard Hardened Redis 7 / Valkey Baseline (${mode.toUpperCase()} Mode)
bind 127.0.0.1 -::1
protected-mode yes
maxmemory 2gb
maxmemory-policy ${pol}
lazyfree-lazy-eviction yes
lazyfree-lazy-expire yes
user default off
user app_svc on >${tok} ~app:* &* +@all -@dangerous -keys -flushall -flushdb -config -debug`;
}

export function auditRedisConfBrowser(rawConf, workload = "queue") {
  const mode = workload === "cache" ? "cache" : "queue";
  const lines = String(rawConf || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"));
  const text = lines.join("\n");
  const findings = [];

  if (/^bind\s+.*0\.0\.0\.0/im.test(text)) {
    findings.push({
      ruleId: "REDIS_PUBLIC_0_0_0_0_BIND",
      severity: "critical",
      title: "Redis binds to 0.0.0.0 (exposes port 6379 to public ransomware / SLAVEOF RCE bots)",
      remediation: "Bind strictly to 127.0.0.1 or private VPC interface IP and enforce mTLS / firewall rules.",
    });
  }

  if (/^protected-mode\s+no\b/im.test(text)) {
    findings.push({
      ruleId: "REDIS_PROTECTED_MODE_DISABLED",
      severity: "critical",
      title: "protected-mode is set to 'no'",
      remediation: "Set 'protected-mode yes' so unauthenticated external interfaces are rejected.",
    });
  }

  const hasAuth = /^(?:requirepass|user\s+\S+\s+on\s+>)/im.test(text);
  if (!hasAuth) {
    findings.push({
      ruleId: "REDIS_NO_AUTH_OR_ACL",
      severity: "critical",
      title: "Neither requirepass nor Redis 6+ ACL user password is configured",
      remediation: "Disable 'user default off' and create a scoped ACL user with >256-bit secret.",
    });
  }

  if (!/^maxmemory\s+\S+/im.test(text)) {
    findings.push({
      ruleId: "REDIS_MISSING_MAXMEMORY_CAP",
      severity: "high",
      title: "Missing 'maxmemory' ceiling (host Linux OOM-killer can terminate redis-server abruptly)",
      remediation: "Set 'maxmemory' to 70-75% of container/VM RAM to allow copy-on-write BGSAVE forks.",
    });
  }

  const polMatch = text.match(/^maxmemory-policy\s+(\S+)/im);
  const detectedPolicy = polMatch ? polMatch[1].toLowerCase() : "noeviction";
  if (mode === "queue" && detectedPolicy.startsWith("allkeys-")) {
    findings.push({
      ruleId: "REDIS_QUEUE_DATA_LOSS_EVICTION_POLICY",
      severity: "critical",
      title: `Queue/Session workload uses '${detectedPolicy}' — Redis will silently delete queued BullMQ/Celery jobs under pressure!`,
      remediation: "Use 'maxmemory-policy noeviction' for job queues and isolate cache keys in a separate Redis instance.",
    });
  } else if (mode === "cache" && detectedPolicy === "noeviction") {
    findings.push({
      ruleId: "REDIS_CACHE_OOM_NOEVICTION",
      severity: "high",
      title: "Cache workload uses 'noeviction' — writes fail with OOM errors once cache fills",
      remediation: "Use 'maxmemory-policy allkeys-lfu' or 'volatile-lfu' for pure cache clusters.",
    });
  }

  const hasCmdBlock = /(?:rename-command\s+(?:FLUSHALL|CONFIG|KEYS)|-@dangerous)/i.test(text);
  if (!hasCmdBlock) {
    findings.push({
      ruleId: "REDIS_DANGEROUS_COMMANDS_EXPOSED",
      severity: "high",
      title: "Dangerous/blocking commands (FLUSHALL, CONFIG, KEYS *) are not restricted via ACL or rename-command",
      remediation: "Add '-@dangerous -keys -flushall -config' to your application ACL user.",
    });
  }

  const weights = { critical: 32, high: 18, medium: 10 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    workload: mode,
    detectedPolicy,
    score,
    grade,
    findings,
    hardenedConf: buildHardenedRedisConfBrowser(mode),
  };
}
