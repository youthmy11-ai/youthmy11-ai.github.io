import { validateLicenseKeyFormat } from "./checkout.js";

export function isSstiGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-ST-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const RAW_USER_TEMPLATE_SSTI_RE = /(?:\brender_template_string\s*\(|\b(?:ejs|pug)\.render\s*\(\s*req\.|\bnunjucks\.renderString\s*\(\s*req\.|\bTemplate\s*\(\s*(?:req\.|user_|raw_))/i;
const UNSANDBOXED_JINJA_ENV_RE = /\bjinja2\.Environment\s*\(/;
const AUTOESCAPE_DISABLED_RE = /(?:autoescape\s*=\s*False|autoescape\s*:\s*false|noEscape\s*:\s*true|<%-\s*req\.)/i;
const EJS_OPTIONS_POLLUTION_RE = /\b(?:res\.render|ejs\.renderFile)\s*\([^,]+,\s*req\.(?:body|query)\s*\)/i;

export function buildHardenedSstiBlueprintBrowser() {
  return `// Hardened ImmutableSandboxedEnvironment + Static File Templates & Explicit Scalar Context
from jinja2.sandbox import ImmutableSandboxedEnvironment
from jinja2 import select_autoescape

sandbox_env = ImmutableSandboxedEnvironment(autoescape=select_autoescape(["html", "xml"]))
safe_tpl = sandbox_env.from_string("Invoice #{{ invoice_id }} for {{ customer_name }}")
html_body = safe_tpl.render(invoice_id=str(inv_id), customer_name=str(cust_name))
res.render("invoice.ejs", { invoiceId: String(req.body.invoiceId), customerName: String(req.body.customerName) });`;
}

export function auditSstiCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (RAW_USER_TEMPLATE_SSTI_RE.test(active)) {
    findings.push({
      ruleId: "ST_RAW_USER_STRING_COMPILED_AS_TEMPLATE_RCE",
      severity: "critical",
      title: "User-controlled string compiled directly via `render_template_string` / `ejs.render` / `nunjucks.renderString` — `{{ __globals__.os.popen }}` SSTI RCE!",
      remediation: "Never compile user strings as executable templates; load static `.html`/`.j2` files from disk and pass user data strictly as context variables.",
    });
  }

  if (UNSANDBOXED_JINJA_ENV_RE.test(active) && !active.includes("SandboxedEnvironment")) {
    findings.push({
      ruleId: "ST_JINJA2_MISSING_SANDBOXED_ENVIRONMENT",
      severity: "critical",
      title: "Standard `jinja2.Environment()` used without `ImmutableSandboxedEnvironment` — exposes Python object dunder traversal (`__mro__` / `__subclasses__`)!",
      remediation: "Use `jinja2.sandbox.ImmutableSandboxedEnvironment(autoescape=select_autoescape(['html', 'xml']))` for any dynamic tenant templates.",
    });
  }

  if (AUTOESCAPE_DISABLED_RE.test(active)) {
    findings.push({
      ruleId: "ST_TEMPLATE_AUTOESCAPE_DISABLED_STORED_XSS",
      severity: "high",
      title: "Template `autoescape=False` / `noEscape: true` or unescaped `<%- req.*` output — enables Stored XSS & PDF SSRF!",
      remediation: "Enable `select_autoescape(['html', 'xml'])` in Jinja2, avoid `noEscape: true` in Handlebars, and use escaped `<%=` tags in EJS.",
    });
  }

  if (EJS_OPTIONS_POLLUTION_RE.test(active)) {
    findings.push({
      ruleId: "ST_EJS_CLIENT_OPTION_OR_CONSTRUCTOR_GADGET",
      severity: "critical",
      title: "Unfiltered `req.body` / `req.query` passed directly to `res.render()` / `ejs.renderFile()` — `settings['view options']['outputFunctionName']` RCE (`CVE-2022-29078`)!",
      remediation: "Construct an explicit allowlisted view-model object (`{ invoiceId, customerName }`) instead of passing `req.body`.",
    });
  }

  const weights = { critical: 35, high: 18, medium: 10 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    findings,
    hardenedSsti: buildHardenedSstiBlueprintBrowser(),
  };
}
