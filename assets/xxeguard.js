import { validateLicenseKeyFormat } from "./checkout.js";

export function isXxeGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-XX-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const XXE_ENTITY_ENABLED_RE = /(?:resolve_entities\s*=\s*True|\bLIBXML_NOENT\b|externalEntities\s*:\s*true|DocumentBuilderFactory\.newInstance\s*\(\s*\)(?![\s\S]*disallow-doctype-decl))/i;
const UNSAFE_STDLIB_XML_RE = /(?:\bxml\.etree\.ElementTree\b|\bET\.fromstring\s*\(|\bminidom\.parseString\s*\(|\bxml\.sax\.parseString\s*\()/;
const UNSAFE_XSLT_RE = /(?:\betree\.XSLT\s*\(|\bTransformerFactory\.newInstance\s*\(\s*\)(?![\s\S]*FEATURE_SECURE_PROCESSING))/;
const XPATH_INJECTION_RE = /\.xpath\s*\(\s*(?:f"[^"]*\{|f'[^']*\{|`[^`]*\$\{|["'][^"']*["']\s*\+)/i;

export function buildHardenedXxeBlueprintBrowser() {
  return `// Hardened defusedxml + DTD-Disabled lxml Parser & Parameterized XPath Variables
import defusedxml.ElementTree as SafeET
from lxml import etree

safe_parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
doc = SafeET.fromstring(raw_soap_xml, forbid_dtd=True, forbid_entities=True, forbid_external=True)
lxml_doc = etree.fromstring(raw_soap_xml.encode("utf-8"), parser=safe_parser)
acct = lxml_doc.xpath("//Account[email=$email and pin=$pin]", email=req_email, pin=req_pin)`;
}

export function auditXxeCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (XXE_ENTITY_ENABLED_RE.test(active)) {
    findings.push({
      ruleId: "XX_EXTERNAL_ENTITY_RESOLUTION_OR_LIBXML_NOENT",
      severity: "critical",
      title: "External XML entity / DTD resolution enabled (`resolve_entities=True` / `LIBXML_NOENT` / unguarded `DocumentBuilderFactory`) — `/etc/passwd` & Cloud IMDS XXE!",
      remediation: "Set `resolve_entities=False, no_network=True, load_dtd=False` in `lxml` and enable `http://apache.org/xml/features/disallow-doctype-decl` in Java/DOM parsers.",
    });
  }

  if (UNSAFE_STDLIB_XML_RE.test(active) && !active.includes("defusedxml")) {
    findings.push({
      ruleId: "XX_UNSAFE_PYTHON_STDLIB_XML_WITHOUT_DEFUSEDXML",
      severity: "high",
      title: "Stdlib `xml.etree.ElementTree` / `minidom` / `xml.sax` used without `defusedxml` — vulnerable to Billion-Laughs entity expansion OOM!",
      remediation: "Replace stdlib XML imports with `defusedxml.ElementTree.fromstring(..., forbid_dtd=True, forbid_entities=True)`.",
    });
  }

  if (UNSAFE_XSLT_RE.test(active)) {
    findings.push({
      ruleId: "XX_XSLT_ARBITRARY_FILE_OR_CODE_EXECUTION",
      severity: "critical",
      title: "Unrestricted `etree.XSLT()` / `TransformerFactory` stylesheet evaluation — allows arbitrary file write (`exsl:document`) & RCE!",
      remediation: "Never evaluate user-supplied XSLT stylesheets; enforce `XSLTAccessControl.DENY_ALL` or `XMLConstants.FEATURE_SECURE_PROCESSING`.",
    });
  }

  if (XPATH_INJECTION_RE.test(active)) {
    findings.push({
      ruleId: "XX_XPATH_STRING_INTERPOLATION_INJECTION",
      severity: "critical",
      title: "String-interpolated `.xpath(f'...')` / template query — allows `' or '1'='1` XPath authentication bypass & full XML tree extraction!",
      remediation: "Bind user inputs as named XPath variables (`doc.xpath('//User[id=$uid]', uid=user_id)`).",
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
    hardenedXxe: buildHardenedXxeBlueprintBrowser(),
  };
}
