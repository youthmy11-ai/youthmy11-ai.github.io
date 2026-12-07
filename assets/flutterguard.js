import { validateLicenseKeyFormat } from "./checkout.js";

export function isFlutterGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-FL-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const BAD_CERT_TRUE_RE = /badCertificateCallback\s*=[\s\S]{0,140}?(?:=>\s*true|\{\s*return\s+true\s*;)/i;
const SHARED_PREFS_TOKEN_RE = /(?:SharedPreferences|GetStorage)[\s\S]{0,220}?(?:setString|write)\s*\(\s*['"][^'"]*(?:token|jwt|secret|password|refresh|api_key)/i;
const UNRESTRICTED_JS_BRIDGE_RE = /JavaScriptMode\.unrestricted[\s\S]{0,220}?addJavaScriptChannel/i;
const NAV_ORIGIN_GUARD_RE = /NavigationDecision\.prevent/i;
const UNOBFUSCATED_RELEASE_RE = /flutter\s+build\s+(?:apk|appbundle|ipa|ios)\b(?![^\r\n]*--obfuscate)/i;

export function buildHardenedFlutterBlueprintBrowser() {
  return `// CI: flutter build apk --release --obfuscate --split-debug-info=build/symbols
import 'dart:io';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:webview_flutter/webview_flutter.dart';

Future<void> initAuth(String jwtToken, List<int> trustedRootPem) async {
  final ctx = SecurityContext(withTrustedRoots: false)..setTrustedCertificatesBytes(trustedRootPem);
  final client = HttpClient(context: ctx);
  const storage = FlutterSecureStorage();
  await storage.write(key: 'access_jwt_token', value: jwtToken);
  final controller = WebViewController()
    ..setNavigationDelegate(NavigationDelegate(
      onNavigationRequest: (req) => req.url.startsWith('https://app.acme.io/')
          ? NavigationDecision.navigate
          : NavigationDecision.prevent,
    ));
}`;
}

export function auditFlutterCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (BAD_CERT_TRUE_RE.test(raw)) {
    findings.push({
      ruleId: "FL_BAD_CERTIFICATE_CALLBACK_ALWAYS_TRUE_MITM",
      severity: "critical",
      title: "Dart `HttpClient` sets `badCertificateCallback => true`, accepting any rogue Wi-Fi MITM TLS certificate!",
      remediation: "Remove `badCertificateCallback => true` and pin roots via `SecurityContext(withTrustedRoots: false)`.",
    });
  }

  if (SHARED_PREFS_TOKEN_RE.test(raw)) {
    findings.push({
      ruleId: "FL_PLAINTEXT_TOKEN_IN_SHARED_PREFERENCES",
      severity: "critical",
      title: "JWT / refresh token / secret written to plaintext XML/plist `SharedPreferences` instead of Keychain/Keystore!",
      remediation: "Persist credentials via `FlutterSecureStorage` (iOS Keychain + Android `EncryptedSharedPreferences`).",
    });
  }

  if (UNRESTRICTED_JS_BRIDGE_RE.test(raw) && !NAV_ORIGIN_GUARD_RE.test(raw)) {
    findings.push({
      ruleId: "FL_WEBVIEW_UNRESTRICTED_JS_CHANNEL_WITHOUT_ORIGIN_PIN",
      severity: "high",
      title: "`WebViewController` exposes `addJavaScriptChannel` with `JavaScriptMode.unrestricted` and no origin allowlist!",
      remediation: "Gate navigation via `NavigationDelegate(onNavigationRequest)` returning `NavigationDecision.prevent` on untrusted origins.",
    });
  }

  if (UNOBFUSCATED_RELEASE_RE.test(raw)) {
    findings.push({
      ruleId: "FL_RELEASE_BUILD_MISSING_DART_OBFUSCATE_SYMBOLS",
      severity: "medium",
      title: "`flutter build apk/appbundle/ipa` omits `--obfuscate --split-debug-info`, exposing Dart class & symbol names!",
      remediation: "Add `--obfuscate --split-debug-info=build/symbols` to all production Flutter mobile release builds.",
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
    safeBlueprint: buildHardenedFlutterBlueprintBrowser(),
  };
}
