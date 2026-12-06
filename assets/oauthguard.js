import { validateLicenseKeyFormat } from "./checkout.js";

export function isOAuthGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-OA-") || upper.startsWith("FS-PRO-BUNDLE-");
}

function base64UrlEncode(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  const b64 = typeof btoa === "function" ? btoa(bin) : Buffer.from(bytes).toString("base64");
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function randomBytes(len) {
  const arr = new Uint8Array(len);
  if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
    globalThis.crypto.getRandomValues(arr);
  } else {
    for (let i = 0; i < len; i++) arr[i] = (i * 41 + 29) & 0xff;
  }
  return arr;
}

export async function generatePkceS256BundleBrowser({
  authEndpoint = "https://auth.example.com/oauth2/authorize",
  clientId = "web-spa-client",
  redirectUri = "https://app.example.com/auth/callback",
  scope = "openid profile email",
} = {}) {
  const verifier = base64UrlEncode(randomBytes(32));
  const enc = new TextEncoder().encode(verifier);
  const digestBuf = await globalThis.crypto.subtle.digest("SHA-256", enc);
  const challenge = base64UrlEncode(new Uint8Array(digestBuf));
  const state = base64UrlEncode(randomBytes(24));
  const nonce = base64UrlEncode(randomBytes(18));

  const qs = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: redirectUri,
    scope,
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: "S256",
  });

  return {
    codeVerifier: verifier,
    codeChallenge: challenge,
    codeChallengeMethod: "S256",
    state,
    nonce,
    hardenedAuthorizeUrl: `${authEndpoint}?${qs.toString()}`,
  };
}

export async function auditOAuthFlowBrowser(rawInput) {
  const text = String(rawInput || "").trim();
  let authEndpoint = "https://auth.example.com/oauth2/authorize";
  const params = {};

  if (text.startsWith("{")) {
    const parsed = JSON.parse(text);
    for (const [k, v] of Object.entries(parsed)) {
      params[k] = Array.isArray(v) ? String(v[0]) : String(v);
    }
    if (params.authorization_endpoint) authEndpoint = params.authorization_endpoint;
  } else {
    try {
      const u = new URL(text);
      authEndpoint = `${u.origin}${u.pathname}`;
      for (const [k, v] of u.searchParams.entries()) params[k] = v;
    } catch {
      const sp = new URLSearchParams(text.replace(/^\?/, ""));
      for (const [k, v] of sp.entries()) params[k] = v;
    }
  }

  const findings = [];
  const respType = (params.response_type || "").toLowerCase();
  const redirectUri = params.redirect_uri || "";
  const state = params.state || "";
  const challenge = params.code_challenge || "";
  const method = (params.code_challenge_method || "").toUpperCase();

  if (respType.split(/\s+/).includes("token")) {
    findings.push({
      ruleId: "OAUTH_DEPRECATED_IMPLICIT_GRANT",
      severity: "critical",
      title: `response_type='${respType}' uses deprecated Implicit flow (leaks bearer tokens in browser history & Referer)`,
      remediation: "Switch to OAuth 2.1 Authorization Code + PKCE (response_type=code & code_challenge_method=S256).",
    });
  }

  if (!challenge || method !== "S256") {
    findings.push({
      ruleId: "OAUTH_MISSING_PKCE_S256",
      severity: method === "PLAIN" || !challenge ? "critical" : "high",
      title: "Missing OAuth 2.1 PKCE SHA-256 challenge (code_challenge + code_challenge_method=S256)",
      remediation: "Generate a 43-128 char CSPRNG code_verifier and send BASE64URL(SHA256(verifier)) with S256.",
    });
  }

  if (state.length < 16) {
    findings.push({
      ruleId: "OAUTH_WEAK_OR_MISSING_CSRF_STATE",
      severity: "high",
      title: "Missing or low-entropy 'state' parameter (<16 chars) enables login CSRF & account-linking hijacks",
      remediation: "Bind a >=128-bit cryptographic 'state' token to the user's pre-login HttpOnly session.",
    });
  }

  if (redirectUri) {
    if (redirectUri.includes("*") || redirectUri.includes("..")) {
      findings.push({
        ruleId: "OAUTH_WILDCARD_OR_TRAVERSAL_REDIRECT_URI",
        severity: "critical",
        title: `redirect_uri '${redirectUri}' contains wildcard (*) or path traversal (..) open-redirect risk`,
        remediation: "Enforce exact byte-for-byte redirect_uri allowlist matching in your IdP.",
      });
    } else if (/^http:\/\//i.test(redirectUri) && !/^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::|\/|$)/i.test(redirectUri)) {
      findings.push({
        ruleId: "OAUTH_CLEARTEXT_HTTP_REDIRECT_URI",
        severity: "critical",
        title: `Non-loopback cleartext HTTP redirect_uri '${redirectUri}' exposes authorization codes over Wi-Fi/LAN`,
        remediation: "Require HTTPS for all non-loopback redirect_uri endpoints.",
      });
    }
  }

  if ("client_secret" in params) {
    findings.push({
      ruleId: "OAUTH_CLIENT_SECRET_IN_AUTHORIZE_REQUEST",
      severity: "critical",
      title: "client_secret exposed in front-channel authorization parameters!",
      remediation: "Never send client_secret in browser redirects; keep secrets strictly on confidential backend token exchanges.",
    });
  }

  const weights = { critical: 35, high: 20, medium: 10 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  const safeRedirect =
    redirectUri.startsWith("https://") && !redirectUri.includes("*") && !redirectUri.includes("..")
      ? redirectUri
      : "https://app.example.com/auth/callback";

  const pkceBundle = await generatePkceS256BundleBrowser({
    authEndpoint,
    clientId: params.client_id || "web-spa-client",
    redirectUri: safeRedirect,
    scope: params.scope || "openid profile email",
  });

  return { score, grade, findings, pkceBundle };
}
