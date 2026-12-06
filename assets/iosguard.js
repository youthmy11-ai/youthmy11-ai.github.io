import { validateLicenseKeyFormat } from "./checkout.js";

export function isIosGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-IO-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const ATS_ARBITRARY_LOADS_RE = /(?:NSAllowsArbitraryLoads|NSExceptionAllowsInsecureHTTPLoads)<\/key>\s*<true\s*\/>/is;
const KEYCHAIN_OR_USERDEFAULTS_SECRET_RE = /(?:kSecAttrAccessibleAlways(?:ThisDeviceOnly)?|UserDefaults\.standard\.set\s*\([^)]*(?:token|secret|password|apiKey))/i;
const AASA_WILDCARD_PATHS_RE = /["']paths["']\s*:\s*\[\s*["']\*["']\s*\]/i;
const WK_MESSAGE_HANDLER_RE = /didReceive\s+message\s*:\s*WKScriptMessage/i;
const WK_ORIGIN_CHECK_RE = /securityOrigin\.(?:host|protocol)/i;

export function buildHardenedIosBlueprintBrowser() {
  return `<!-- Hardened OWASP MASVS Info.plist (Strict TLS 1.3 ATS) + Scoped AASA + Enclave Keychain -->
<key>NSAppTransportSecurity</key>
<dict>
  <key>NSAllowsArbitraryLoads</key>
  <false/>
</dict>

// Scoped AASA components (exclude OAuth callback & logout paths!)
{
  "applinks": {
    "details": [{
      "appIDs": ["TEAMID.com.acme.pay"],
      "components": [
        { "/": "/oauth/*", "exclude": true },
        { "/": "/checkout/*" }
      ]
    }]
  }
}

// Swift Secure Enclave / WhenUnlockedThisDeviceOnly Keychain + Pinned WKWebView Origin
let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage, nil)!
func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
    guard message.frameInfo.isMainFrame,
          message.frameInfo.securityOrigin.protocol == "https",
          message.frameInfo.securityOrigin.host == "pay.acme.io" else { return }
    WalletSigner.sign(payload: message.body)
}`;
}

export function auditIosCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("//") && !ln.trim().startsWith("<!--"))
    .join("\n");

  const findings = [];

  if (ATS_ARBITRARY_LOADS_RE.test(active)) {
    findings.push({
      ruleId: "IO_ATS_ALLOWS_ARBITRARY_CLEARTEXT_LOADS",
      severity: "critical",
      title: "`Info.plist` sets `NSAllowsArbitraryLoads` / `NSExceptionAllowsInsecureHTTPLoads` = `<true/>`, disabling iOS App Transport Security!",
      remediation: "Set `NSAllowsArbitraryLoads` to `<false/>` and enforce TLS 1.2/1.3 across all API domains.",
    });
  }

  if (KEYCHAIN_OR_USERDEFAULTS_SECRET_RE.test(active)) {
    findings.push({
      ruleId: "IO_INSECURE_KEYCHAIN_OR_USERDEFAULTS_TOKEN_STORAGE",
      severity: "critical",
      title: "Secrets stored in plaintext `UserDefaults` or deprecated `kSecAttrAccessibleAlways` Keychain class!",
      remediation: "Store tokens in Keychain using `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (never `UserDefaults`).",
    });
  }

  if (AASA_WILDCARD_PATHS_RE.test(active)) {
    findings.push({
      ruleId: "IO_AASA_UNIVERSAL_LINK_WILDCARD_PATHS",
      severity: "medium",
      title: "`apple-app-site-association` uses wildcard `\"paths\": [\"*\"]` exposing OAuth/reset routes to Universal-Link hijacking!",
      remediation: "Use modern AASA `components` array with explicit prefixes and `{ \"/\": \"/oauth/*\", \"exclude\": true }`.",
    });
  }

  if (WK_MESSAGE_HANDLER_RE.test(active) && !WK_ORIGIN_CHECK_RE.test(active)) {
    findings.push({
      ruleId: "IO_WKWEBVIEW_SCRIPT_MESSAGE_MISSING_ORIGIN_PIN",
      severity: "high",
      title: "`WKScriptMessageHandler` processes JS bridge messages without verifying `frameInfo.isMainFrame` & `securityOrigin.host`!",
      remediation: "Verify `message.frameInfo.isMainFrame`, `protocol == \"https\"`, and exact `securityOrigin.host` before invoking native bridges.",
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
    hardenedIos: buildHardenedIosBlueprintBrowser(),
  };
}
