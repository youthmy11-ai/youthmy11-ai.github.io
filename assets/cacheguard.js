import { validateLicenseKeyFormat } from "./checkout.js";

export function isCacheGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-CH-") || upper.startsWith("FS-PRO-BUNDLE-");
}

export function buildHardenedCacheHeadersBrowser(routeType = "authenticated") {
  if (routeType === "static_immutable") {
    return "Cache-Control: public, max-age=31536000, immutable\nVary: Accept-Encoding";
  }
  if (routeType === "public_swr") {
    return "Cache-Control: public, max-age=60, s-maxage=600, stale-while-revalidate=86400\nVary: Accept-Encoding";
  }
  return "Cache-Control: private, no-store, no-cache, must-revalidate\nPragma: no-cache\nVary: Authorization, Cookie";
}

export function auditCacheHeadersBrowser(rawHeaders, routeType = "authenticated") {
  const hdrs = {};
  for (const ln of String(rawHeaders || "").split(/\r?\n/)) {
    const idx = ln.indexOf(":");
    if (idx > 0) hdrs[ln.slice(0, idx).trim().toLowerCase()] = ln.slice(idx + 1).trim();
  }

  const cc = (hdrs["cache-control"] || "").toLowerCase();
  const vary = (hdrs.vary || "").toLowerCase();
  const hasSetCookie = "set-cookie" in hdrs;
  const findings = [];

  if (hasSetCookie && (cc.includes("public") || cc.includes("s-maxage"))) {
    findings.push({
      ruleId: "CACHE_PUBLIC_SET_COOKIE_SESSION_LEAK",
      severity: "critical",
      title: "Response sets 'Set-Cookie' alongside 'Cache-Control: public / s-maxage' — CDN can cache & serve User A's session cookie to User B!",
      remediation: "Strip Set-Cookie on public edge assets or switch Cache-Control to 'private, no-store'.",
    });
  }

  if (routeType === "authenticated" && (!cc.includes("no-store") || cc.includes("public"))) {
    findings.push({
      ruleId: "CACHE_WEB_DECEPTION_MISSING_NO_STORE",
      severity: "critical",
      title: "Authenticated / API route lacks 'Cache-Control: private, no-store' (vulnerable to /account/x.css Web Cache Deception!)",
      remediation: "Enforce 'Cache-Control: private, no-store, no-cache, must-revalidate' on all user-specific routes.",
    });
  }

  if (vary.trim() === "*") {
    findings.push({
      ruleId: "CACHE_VARY_WILDCARD_ZERO_HIT_RATE",
      severity: "medium",
      title: "Vary: * disables RFC 9111 shared CDN caching completely",
      remediation: "Specify explicit Vary headers such as 'Vary: Accept-Encoding' or 'Vary: Authorization'.",
    });
  }

  if (routeType === "authenticated" && !vary.includes("authorization") && !vary.includes("cookie") && !cc.includes("no-store")) {
    findings.push({
      ruleId: "CACHE_UNKEYED_AUTH_HEADER",
      severity: "high",
      title: "Authenticated response omits Authorization/Cookie from Vary while remaining cacheable",
      remediation: "Add 'Vary: Authorization, Cookie' and 'Cache-Control: private, no-store'.",
    });
  }

  const weights = { critical: 40, high: 20, medium: 10 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    routeType,
    score,
    grade,
    findings,
    hardenedHeaders: buildHardenedCacheHeadersBrowser(routeType),
  };
}
