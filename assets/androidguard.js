import { validateLicenseKeyFormat } from "./checkout.js";

export function isAndroidGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-AD-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const CLEARTEXT_OR_UNPROTECTED_EXPORT_RE = /(?:usesCleartextTraffic\s*=\s*["']true["']|<activity[^>]*android:exported\s*=\s*["']true["'](?![^>]*android:permission)(?![^>]*MAIN))/is;
const WEBVIEW_RCE_OR_INTENT_URL_RE = /(?:addJavascriptInterface\s*\(|allowUniversalAccessFromFileURLs\s*=\s*true|setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)|loadUrl\s*\(\s*intent\.getStringExtra)/i;
const BROWSABLE_FILTER_RE = /<intent-filter([^>]*)>([\s\S]*?)<\/intent-filter>/gi;
const DEBUGGABLE_OR_BACKUP_RE = /(?:android:debuggable\s*=\s*["']true["']|android:allowBackup\s*=\s*["']true["'])/i;

export function buildHardenedAndroidBlueprintBrowser() {
  return `<!-- Hardened OWASP MASVS AndroidManifest.xml + Verified App Links + Safe WebView -->
<application
    android:allowBackup="false"
    android:debuggable="false"
    android:usesCleartextTraffic="false"
    android:networkSecurityConfig="@xml/network_security_config">
  <activity
      android:name=".WebCheckoutActivity"
      android:exported="true"
      android:permission="com.acme.permission.LAUNCH_CHECKOUT">
    <intent-filter android:autoVerify="true">
      <action android:name="android.intent.action.VIEW" />
      <category android:name="android.intent.category.DEFAULT" />
      <category android:name="android.intent.category.BROWSABLE" />
      <data android:scheme="https" android:host="pay.acme.io" android:pathPrefix="/checkout" />
    </intent-filter>
  </activity>
</application>

// Hardened Kotlin WebView: strict HTTPS host allowlist + file access disabled
val uri = Uri.parse(rawUrl)
require(uri.scheme == "https" && uri.host == "pay.acme.io") { "UNTRUSTED_WEBVIEW_ORIGIN" }
webView.settings.allowFileAccess = false`;
}

export function auditAndroidCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("//") && !ln.trim().startsWith("<!--"))
    .join("\n");

  const findings = [];

  if (CLEARTEXT_OR_UNPROTECTED_EXPORT_RE.test(active)) {
    findings.push({
      ruleId: "AD_EXPORTED_COMPONENT_OR_CLEARTEXT_TRAFFIC",
      severity: "critical",
      title: "Unprotected `android:exported=\"true\"` Activity or `usesCleartextTraffic=\"true\"` enabled!",
      remediation: "Set `android:usesCleartextTraffic=\"false\"` and guard exported components with signature permissions.",
    });
  }

  if (WEBVIEW_RCE_OR_INTENT_URL_RE.test(active)) {
    findings.push({
      ruleId: "AD_WEBVIEW_JS_BRIDGE_OR_INTENT_URL_INJECTION",
      severity: "critical",
      title: "WebView exposes `addJavascriptInterface` / `UniversalFileAccess` or loads unvalidated Intent extra URL!",
      remediation: "Validate HTTPS scheme + exact host allowlist before `webView.loadUrl()`, disable file access, and replace `addJavascriptInterface` with origin-pinned `WebMessageListener`.",
    });
  }

  let m;
  BROWSABLE_FILTER_RE.lastIndex = 0;
  while ((m = BROWSABLE_FILTER_RE.exec(active)) !== null) {
    const attrs = m[1] || "";
    const body = m[2] || "";
    if (
      body.includes("BROWSABLE") &&
      ((!attrs.includes('autoVerify="true"') && !attrs.includes("autoVerify='true'")) || !body.includes('android:scheme="https"'))
    ) {
      findings.push({
        ruleId: "AD_DEEPLINK_MISSING_AUTOVERIFY_HTTPS_APPLINK",
        severity: "high",
        title: "BROWSABLE `<intent-filter>` lacks `android:autoVerify=\"true\"` + HTTPS App Link `assetlinks.json` binding!",
        remediation: "Use `<intent-filter android:autoVerify=\"true\">` with `android:scheme=\"https\"` and publish `/.well-known/assetlinks.json`.",
      });
      break;
    }
  }

  if (DEBUGGABLE_OR_BACKUP_RE.test(active)) {
    findings.push({
      ruleId: "AD_DEBUGGABLE_OR_ALLOWBACKUP_ENABLED",
      severity: "medium",
      title: "Manifest enables `android:debuggable=\"true\"` or unrestricted `android:allowBackup=\"true\"`!",
      remediation: "Enforce `android:debuggable=\"false\"` and `android:allowBackup=\"false\"` (or explicit `dataExtractionRules`).",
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
    hardenedAndroid: buildHardenedAndroidBlueprintBrowser(),
  };
}
