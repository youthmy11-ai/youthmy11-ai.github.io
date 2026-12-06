import { validateLicenseKeyFormat } from "./checkout.js";

export function isSloGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-SL-") || upper.startsWith("FS-PRO-BUNDLE-");
}

export function compileSloSpecBrowser(rawOrObj) {
  const spec = typeof rawOrObj === "string" ? JSON.parse(rawOrObj) : rawOrObj || {};
  const service = String(spec.service || "checkout-api").replace(/[^a-zA-Z0-9_-]/g, "-") || "checkout-api";
  const targetPct = Number(spec.target_pct ?? 99.9);
  const windowDays = Number(spec.window_days ?? 30);
  const avgRps = Number(spec.avg_rps ?? 100);
  const obsErr = Number(spec.observed_error_rate_pct ?? 0) / 100;
  const deps = Array.isArray(spec.serial_dependencies_pct) ? spec.serial_dependencies_pct.map(Number) : [];

  const budgetRatio = Math.max(1e-9, 1 - targetPct / 100);
  const allowedDowntimeMinutes = Math.round(windowDays * 1440 * budgetRatio * 100) / 100;
  const allowedFailedRequests = Math.round(avgRps * windowDays * 86400 * budgetRatio);
  let ceilingPct = 100;
  for (const d of deps) ceilingPct *= d / 100;
  ceilingPct = Math.round(ceilingPct * 100000) / 100000;

  const findings = [];
  if (deps.length > 0 && targetPct > ceilingPct) {
    findings.push({
      severity: "CRITICAL",
      code: "SLO_EXCEEDS_SERIAL_DEPENDENCY_CEILING",
      detail: `Target SLO (${targetPct}%) exceeds serial dependency ceiling (${ceilingPct}%)!`,
    });
  }

  const currentBurnRate = Math.round((obsErr / budgetRatio) * 100) / 100;
  if (currentBurnRate >= 14.4) {
    findings.push({
      severity: "CRITICAL",
      code: "SLO_CRITICAL_FAST_BURN_14_4X",
      detail: `Current burn rate is ${currentBurnRate}x (>= 14.4x exhausts 30d budget in 50 hours)!`,
    });
  } else if (currentBurnRate >= 6.0) {
    findings.push({
      severity: "HIGH",
      code: "SLO_HIGH_BURN_6X",
      detail: `Current burn rate is ${currentBurnRate}x (>= 6x page threshold).`,
    });
  }

  const fast = (14.4 * budgetRatio).toFixed(6);
  const med = (6.0 * budgetRatio).toFixed(6);
  const slow = (1.0 * budgetRatio).toFixed(6);
  const pascal = service.split(/[-_]/).map((w) => (w ? w[0].toUpperCase() + w.slice(1) : "")).join("");

  const prometheusRulesYaml = `groups:
  - name: ${service}-slo-burn-rate
    rules:
      - alert: ${pascal}SloFastBurnPage
        expr: (http_requests:burn_rate5m{service="${service}"} > ${fast}) and (http_requests:burn_rate1h{service="${service}"} > ${fast})
        for: 2m
        labels: { severity: critical, service: ${service} }
      - alert: ${pascal}SloMediumBurnPage
        expr: (http_requests:burn_rate30m{service="${service}"} > ${med}) and (http_requests:burn_rate6h{service="${service}"} > ${med})
        for: 15m
        labels: { severity: high, service: ${service} }
      - alert: ${pascal}SloSlowBurnTicket
        expr: (http_requests:burn_rate6h{service="${service}"} > ${slow}) and (http_requests:burn_rate3d{service="${service}"} > ${slow})
        for: 1h
        labels: { severity: warning, service: ${service} }`;

  const score = Math.max(0, 100 - findings.reduce((a, f) => a + (f.severity === "CRITICAL" ? 35 : 20), 0));
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 60 ? "C" : "F";
  const markdownReport = [
    `# SloGuard SRE Error-Budget Audit — Grade ${grade} (${score}/100)`,
    `- Allowed Downtime (${windowDays}d): ${allowedDowntimeMinutes} mins · Allowed Errors: ${allowedFailedRequests.toLocaleString()} · Burn Rate: ${currentBurnRate}x`,
    ...findings.map((f) => `- [${f.severity}] ${f.code}: ${f.detail}`),
  ].join("\n");

  return {
    score,
    grade,
    allowedDowntimeMinutes,
    allowedFailedRequests,
    compositeDependencyCeilingPct: ceilingPct,
    currentBurnRate,
    findings,
    prometheusRulesYaml,
    markdownReport,
  };
}
