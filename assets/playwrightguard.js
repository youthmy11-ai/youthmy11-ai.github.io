import { validateLicenseKeyFormat } from "./checkout.js";

export function isPlaywrightGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-PW-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const NO_SANDBOX_RE = /(?:--no-sandbox|--disable-setuid-sandbox|chromiumSandbox\s*:\s*false)/i;
const DYNAMIC_PAGE_RENDER_RE = /page\.(?:goto|setContent)\s*\((?!\s*["']https:\/\/)/i;
const ROUTE_SSRF_GUARD_RE = /(?:\.route\s*\(\s*["']\*\*\/\*["']|ALLOWED_[A-Z_]*HOSTS)/i;
const IGNORE_HTTPS_RE = /(?:ignoreHTTPSErrors\s*:\s*true|--ignore-certificate-errors)/i;
const PLAINTEXT_STORAGE_STATE_RE = /storageState\s*:\s*["'][^"']+\.json["']/i;
const GITIGNORE_GUARD_RE = /\.gitignore|process\.env\.EPHEMERAL_AUTH/i;

export function buildHardenedPlaywrightBlueprintBrowser() {
  return `// Hardened Zero-Trust Playwright Renderer: OS Sandbox + context.route SSRF Firewall + Strict TLS + Ephemeral Context
import { chromium } from "playwright";

const ALLOWED_PDF_HOSTS = new Set(["invoices.acme.io", "cdn.acme.io"]);

export async function renderInvoicePdf(targetUrl: string) {
  const parsed = new URL(targetUrl);
  if (parsed.protocol !== "https:" || !ALLOWED_PDF_HOSTS.has(parsed.hostname)) {
    throw new Error("Blocked untrusted PDF target origin");
  }
  const browser = await chromium.launch({ chromiumSandbox: true });
  const context = await browser.newContext({ ignoreHTTPSErrors: false, acceptDownloads: false });
  await context.route("**/*", (route) => {
    const u = new URL(route.request().url());
    if (u.protocol !== "https:" || !ALLOWED_PDF_HOSTS.has(u.hostname)) return route.abort("blockedbyclient");
    return route.continue();
  });
  const page = await context.newPage();
  await page.goto(parsed.toString(), { waitUntil: "networkidle", timeout: 10000 });
  const pdf = await page.pdf({ format: "A4" });
  await browser.close();
  return pdf;
}`;
}

export function auditPlaywrightCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (NO_SANDBOX_RE.test(raw)) {
    findings.push({
      ruleId: "PW_NO_SANDBOX_CHROMIUM_CONTAINER_ESCAPE",
      severity: "critical",
      title: "Headless Chromium launched with `--no-sandbox` / `chromiumSandbox: false`, exposing host kernel to V8 renderer exploits!",
      remediation: "Enable `chromiumSandbox: true` with a non-root container user and seccomp/userns profile instead of `--no-sandbox`.",
    });
  }

  if (DYNAMIC_PAGE_RENDER_RE.test(raw) && !ROUTE_SSRF_GUARD_RE.test(raw)) {
    findings.push({
      ruleId: "PW_UNFILTERED_PAGE_GOTO_OR_PDF_IMDS_FILE_SSRF",
      severity: "critical",
      title: "`page.goto()` / `page.setContent()` renders dynamic input without `context.route('**/*')` SSRF host & protocol firewall!",
      remediation: "Intercept all subrequests via `context.route('**/*')` and abort `file://` schemes and private/IMDS IPs (`169.254.169.254`).",
    });
  }

  if (IGNORE_HTTPS_RE.test(raw)) {
    findings.push({
      ruleId: "PW_IGNORE_HTTPS_ERRORS_TLS_MITM",
      severity: "high",
      title: "Browser context sets `ignoreHTTPSErrors: true` / `--ignore-certificate-errors`, allowing TLS interception of auth tokens!",
      remediation: "Set `ignoreHTTPSErrors: false` and mount internal CA roots explicitly via `NODE_EXTRA_CA_CERTS`.",
    });
  }

  if (PLAINTEXT_STORAGE_STATE_RE.test(raw) && !GITIGNORE_GUARD_RE.test(raw)) {
    findings.push({
      ruleId: "PW_PLAINTEXT_STORAGE_STATE_COOKIE_ARTIFACT_LEAK",
      severity: "medium",
      title: "Session cookies & localStorage tokens persisted to plaintext `storageState` `.json` file risking repo/CI artifact leaks!",
      remediation: "Store auth state in gitignored ephemeral tmpfs directories and scrub CI artifacts post-run.",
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
    safeBlueprint: buildHardenedPlaywrightBlueprintBrowser(),
  };
}
