/**
 * CronPulse & Job Scheduler Studio — Client-Side Engine (Web App #20)
 * Zero-Backend 5-Field POSIX Cron Parser, Next-Run UTC Simulator, Collision Detector & systemd/Actions Exporter
 */

import { validateLicenseKeyFormat } from "./checkout.js";

const MACROS = Object.freeze({
  "@hourly": "0 * * * *",
  "@daily": "0 0 * * *",
  "@midnight": "0 0 * * *",
  "@weekly": "0 0 * * 0",
  "@monthly": "0 0 1 * *",
  "@yearly": "0 0 1 1 *",
  "@annually": "0 0 1 1 *",
});

function parseField(token, minVal, maxVal, isDow = false) {
  const set = new Set();
  for (const rawPart of String(token || "").split(",")) {
    const part = rawPart.trim();
    if (!part) throw new Error("Empty cron field segment.");
    let base = part;
    let step = 1;
    if (part.includes("/")) {
      const [b, s] = part.split("/");
      if (!/^\d+$/.test(s) || Number(s) <= 0) throw new Error(`Invalid cron step '/${s}'.`);
      base = b;
      step = Number(s);
    }

    let start;
    let end;
    if (base === "*") {
      start = minVal;
      end = maxVal;
    } else if (base.includes("-")) {
      const [a, b] = base.split("-");
      start = Number(a);
      end = Number(b);
    } else {
      let v = Number(base);
      if (!Number.isInteger(v)) throw new Error(`Invalid cron value '${base}'.`);
      if (isDow && v === 7) v = 0;
      start = v;
      end = part.includes("/") ? maxVal : v;
    }

    for (let v = start; v <= end; v += step) {
      const norm = isDow && v === 7 ? 0 : v;
      if (norm < minVal || norm > maxVal) {
        throw new Error(`Cron value ${v} out of range [${minVal}, ${maxVal}].`);
      }
      set.add(norm);
    }
  }
  return [...set].sort((a, b) => a - b);
}

export function parseCronExpression(expr = "") {
  let cleaned = String(expr || "").trim().toLowerCase();
  if (MACROS[cleaned]) cleaned = MACROS[cleaned];
  const parts = cleaned.split(/\s+/);
  if (parts.length !== 5) {
    throw new Error("Expected a 5-field cron expression (minute hour day-of-month month day-of-week).");
  }

  const minutes = parseField(parts[0], 0, 59);
  const hours = parseField(parts[1], 0, 23);
  const doms = parseField(parts[2], 1, 31);
  const months = parseField(parts[3], 1, 12);
  const dows = parseField(parts[4], 0, 6, true);

  const warnings = [];
  if (parts[0] === "0") {
    warnings.push("Runs at exact minute :00 — add jitter (RandomizedDelaySec) to avoid API/DB thundering-herd spikes.");
  }
  if (parts[2] !== "*" && parts[4] !== "*") {
    warnings.push("POSIX OR-Trap: restricting both day-of-month and day-of-week triggers when EITHER matches!");
  }

  return {
    normalized: parts.join(" "),
    parts,
    minutes,
    hours,
    doms,
    months,
    dows,
    domWildcard: parts[2] === "*",
    dowWildcard: parts[4] === "*",
    warnings,
  };
}

function matchesUtcDate(spec, dt) {
  const m = dt.getUTCMonth() + 1;
  const dom = dt.getUTCDate();
  const h = dt.getUTCHours();
  const min = dt.getUTCMinutes();
  const dow = dt.getUTCDay(); // 0=Sun..6=Sat

  if (!spec.months.includes(m)) return false;
  if (!spec.hours.includes(h) || !spec.minutes.includes(min)) return false;

  const domOk = spec.doms.includes(dom);
  const dowOk = spec.dows.includes(dow);
  if (spec.domWildcard && spec.dowWildcard) return true;
  if (spec.domWildcard) return dowOk;
  if (spec.dowWildcard) return domOk;
  return domOk || dowOk;
}

export function simulateNextCronRuns(expr, { count = 5, startIso = "2026-12-07T09:00:00Z" } = {}) {
  const spec = parseCronExpression(expr);
  const baseMs = Date.parse(startIso);
  let curMs = Math.floor(baseMs / 60000) * 60000 + 60000;
  const runs = [];
  let steps = 0;
  while (runs.length < count && steps < 525600) {
    const dt = new Date(curMs);
    if (matchesUtcDate(spec, dt)) {
      runs.push(dt.toISOString().slice(0, 16).replace("T", " ") + " UTC");
    }
    curMs += 60000;
    steps += 1;
  }
  return { normalized: spec.normalized, warnings: spec.warnings, runs };
}

export function buildSchedulerBundle(jobName, expr, command, jitterSec = 30) {
  const spec = parseCronExpression(expr);
  const slug =
    String(jobName || "scheduled-job")
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "-")
      .replace(/^-+|-+$/g, "") || "scheduled-job";
  const cmd = String(command || "/usr/local/bin/job.sh").trim();

  return {
    slug,
    systemdService: `[Unit]\nDescription=ForgeSuite Job — ${slug}\n\n[Service]\nType=oneshot\nExecStart=${cmd}\nNoNewPrivileges=true\nPrivateTmp=true\n`,
    systemdTimer: `[Unit]\nDescription=Timer for ${slug} (${spec.normalized})\n\n[Timer]\nOnCalendar=*-*-* *:*:00\nRandomizedDelaySec=${Number(jitterSec) || 30}\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n`,
    githubActionsYml: `name: ${slug}\non:\n  schedule:\n    - cron: '${spec.normalized}'\n  workflow_dispatch:\n\njobs:\n  execute:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: ${cmd}\n`,
    wranglerToml: `[triggers]\ncrons = ["${spec.normalized}"]\n`,
  };
}

export function isCronPulsePro(licenseKey = "") {
  const upper = String(licenseKey || "").trim().toUpperCase();
  return (
    validateLicenseKeyFormat(upper) &&
    (upper.startsWith("FS-PRO-CP-") || upper.startsWith("FS-PRO-BUNDLE-"))
  );
}
