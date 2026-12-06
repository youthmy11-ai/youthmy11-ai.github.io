import { validateLicenseKeyFormat } from "./checkout.js";

export function isLdapGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-LD-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const RAW_FILTER_INJECTION_RE = /(?:f['"`][^'"`]*\(\s*[&|!]?\s*\([a-z0-9_-]+=\{[^}]+\}|`[^`]*\(\s*[&|!]?\s*\([a-z0-9_-]+=\$\{[^}]+\}|\(\s*[&|!]?\s*\([a-z0-9_-]+=['"]\s*\+\s*[a-z0-9_.]+)/i;
const SAFE_FILTER_ESCAPE_RE = /(?:escape_filter_chars|escapeFilter|ldap\.escape|EqualityFilter|safe_user)/i;
const SIMPLE_BIND_CALL_RE = /(?:\.bind\s*\(|Connection\s*\([^)]*password\s*=|client\.bind\s*\()/i;
const NON_EMPTY_PASSWORD_GUARD_RE = /(?:not\s+password|!password|password\.trim\(\)\.length\s*===\s*0|len\(password\)\s*==\s*0|password\.strip\(\))/i;
const CLEARTEXT_LDAP_OR_NO_TLS_RE = /(?:['"`]ldap:\/\/|TLS_REQCERT\s+never|CERT_NONE|rejectUnauthorized\s*:\s*false)/i;
const RAW_DN_CONCAT_RE = /(?:f['"`](?:cn|uid)=['"]?\{[^}]+\}|`(?:cn|uid)=\$\{[^}]+\}|['"](?:cn|uid)=['"]\s*\+\s*[a-z0-9_.]+)/i;
const SAFE_DN_ESCAPE_RE = /(?:escape_rdn|escape_dn_chars|escapeDN|safe_rdn)/i;

export function buildHardenedLdapBlueprintBrowser() {
  return `# Hardened LDAPS TLS 1.3 + RFC 4515 Escaped Filter + Non-Empty Bind Guard
import ssl
from ldap3 import Server, Connection, Tls
from ldap3.utils.conv import escape_filter_chars
from ldap3.utils.dn import escape_rdn

def authenticate_employee_safe(username: str, password: str) -> bool:
    if not username or not password or not password.strip():
        raise ValueError("Empty password rejected (blocks RFC 4513 §5.1.2 anonymous bind)")
    tls_cfg = Tls(validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLS_CLIENT)
    server = Server("ldaps://ad.corp.acme.io:636", use_ssl=True, tls=tls_cfg, connect_timeout=5)
    safe_rdn = escape_rdn(username)
    user_dn = f"cn={safe_rdn},ou=Employees,dc=acme,dc=io"
    conn = Connection(server, user=user_dn, password=password, authentication="SIMPLE", raise_exceptions=True)
    if not conn.bind():
        return False
    safe_user = escape_filter_chars(username)
    conn.search("dc=acme,dc=io", f"(&(sAMAccountName={safe_user})(objectClass=user))", size_limit=2, time_limit=5)
    return len(conn.entries) == 1`;
}

export function auditLdapCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (RAW_FILTER_INJECTION_RE.test(active) && !SAFE_FILTER_ESCAPE_RE.test(active)) {
    findings.push({
      ruleId: "LD_RAW_LDAP_SEARCH_FILTER_INJECTION",
      severity: "critical",
      title: "Unescaped user input interpolated into RFC 4515 LDAP search filter (`CWE-90`) — `*)(uid=*` bypasses group checks & dumps directory attributes!",
      remediation: "Escape all filter values with `ldap3.utils.conv.escape_filter_chars()` or construct typed AST filters via `ldapjs` `EqualityFilter`.",
    });
  }

  if (SIMPLE_BIND_CALL_RE.test(active) && !NON_EMPTY_PASSWORD_GUARD_RE.test(active)) {
    findings.push({
      ruleId: "LD_EMPTY_PASSWORD_ANONYMOUS_SIMPLE_BIND",
      severity: "critical",
      title: "LDAP Simple Bind lacks non-empty `password` guard — RFC 4513 §5.1.2 treats empty passwords as Unauthenticated Bind and returns `success (0)`!",
      remediation: "Reject empty or whitespace-only `password` strings in application code BEFORE invoking `conn.bind()`.",
    });
  }

  if (CLEARTEXT_LDAP_OR_NO_TLS_RE.test(active)) {
    findings.push({
      ruleId: "LD_CLEARTEXT_LDAP_URI_OR_DISABLED_CERT_VERIFY",
      severity: "high",
      title: "Cleartext `ldap://:389` URI or disabled TLS certificate check (`CERT_NONE` / `TLS_REQCERT never`) exposes Domain Controller credentials!",
      remediation: "Connect exclusively over `ldaps://:636` with `ssl.CERT_REQUIRED` and strict hostname verification.",
    });
  }

  if (RAW_DN_CONCAT_RE.test(active) && !SAFE_DN_ESCAPE_RE.test(active)) {
    findings.push({
      ruleId: "LD_UNESCAPED_DISTINGUISHED_NAME_TRAVERSAL",
      severity: "medium",
      title: "Distinguished Name (`cn=...`) built via raw string interpolation without `escape_rdn()` — allows comma/plus RDN traversal across OUs!",
      remediation: "Escape Relative Distinguished Name values using `ldap3.utils.dn.escape_rdn()` or `escape_dn_chars()`.",
    });
  }

  const weights = { critical: 35, high: 20, medium: 15 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    findings,
    hardenedLdap: buildHardenedLdapBlueprintBrowser(),
  };
}
