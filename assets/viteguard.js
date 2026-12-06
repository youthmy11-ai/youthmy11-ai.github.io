import { validateLicenseKeyFormat } from "./checkout.js";

export function isViteGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-VT-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const FS_TRAVERSAL_OR_EXPOSED_DEV_RE = /(?:fs\s*:\s*\{[^\}]*strict\s*:\s*false|host\s*:\s*(?:true|["']0\.0\.0\.0["'])[\s\S]{0,160}?cors\s*:\s*true)/i;
const PROCESS_ENV_OR_VITE_SECRET_RE = /(?:["']process\.env["']\s*:\s*process\.env|\bVITE_(?!PUBLIC_)[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|DATABASE_URL|PASSWORD)[A-Z0-9_]*)/i;
const PUBLIC_SOURCEMAP_RE = /sourcemap\s*:\s*(?:true|["']inline["'])/i;
const INSECURE_PROXY_TLS_RE = /proxy\s*:[\s\S]{0,240}?secure\s*:\s*false/i;

export function buildHardenedViteBlueprintBrowser() {
  return `// Hardened vite.config.ts: Loopback Dev Server + Strict fs.deny + Hidden Sentry Sourcemaps + Scoped Public Keys
import { defineConfig } from "vite";

export default defineConfig({
  envPrefix: "VITE_PUBLIC_",
  server: {
    host: "127.0.0.1",
    cors: false,
    fs: {
      strict: true,
      deny: [".env", ".env.*", "*.pem", "*.crt", ".git/**"],
    },
    proxy: {
      "/api": { target: "https://api.acme.io", changeOrigin: true, secure: true },
    },
  },
  build: {
    sourcemap: "hidden",
  },
});`;
}

export function auditViteCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (FS_TRAVERSAL_OR_EXPOSED_DEV_RE.test(raw)) {
    findings.push({
      ruleId: "VT_DEV_SERVER_FS_STRICT_FALSE_OR_OPEN_CORS_HOST",
      severity: "critical",
      title: "Vite server disables `fs.strict` or exposes `0.0.0.0` + `cors: true`, allowing `/@fs/` arbitrary local `.env`/SSH file reads!",
      remediation: "Bind dev server to `127.0.0.1`, set `cors: false`, and enforce `fs: { strict: true, deny: ['.env', '.env.*'] }`.",
    });
  }

  if (PROCESS_ENV_OR_VITE_SECRET_RE.test(raw)) {
    findings.push({
      ruleId: "VT_PROCESS_ENV_DUMP_OR_VITE_SECRET_IN_CLIENT_BUNDLE",
      severity: "critical",
      title: "`define['process.env'] = process.env` or `VITE_*_SECRET` inlines server credentials directly into public `dist/*.js`!",
      remediation: "Never serialize full `process.env`; restrict `envPrefix` to `VITE_PUBLIC_` and keep secrets on backend/edge.",
    });
  }

  if (PUBLIC_SOURCEMAP_RE.test(raw)) {
    findings.push({
      ruleId: "VT_PRODUCTION_SOURCEMAP_PUBLICLY_DEPLOYED",
      severity: "high",
      title: "`build.sourcemap: true` / `'inline'` publishes full unminified TypeScript source tree to public CDN!",
      remediation: "Use `sourcemap: 'hidden'` (upload `.map` privately to Sentry/Datadog and delete before CDN publish) or `false`.",
    });
  }

  if (INSECURE_PROXY_TLS_RE.test(raw)) {
    findings.push({
      ruleId: "VT_PROXY_TLS_VERIFICATION_DISABLED",
      severity: "medium",
      title: "Vite/Webpack proxy sets `secure: false`, disabling upstream TLS certificate validation!",
      remediation: "Set `secure: true` and trust local mkcert CAs via `NODE_EXTRA_CA_CERTS`.",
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
    safeBlueprint: buildHardenedViteBlueprintBrowser(),
  };
}
