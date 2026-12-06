import { validateLicenseKeyFormat } from "./checkout.js";

const WEAK_DEFAULT_SECRETS = [
  "secret",
  "changeme",
  "password",
  "123456",
  "jwt-secret",
  "jwt_secret",
  "your-256-bit-secret",
  "development",
  "supersecret",
  "admin",
];

const SENSITIVE_CLAIM_KEYS = new Set([
  "password",
  "passwd",
  "secret",
  "api_key",
  "apikey",
  "private_key",
  "ssn",
  "credit_card",
  "cvv",
]);

export function isJwtAuthPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-JA-") || upper.startsWith("FS-PRO-BUNDLE-");
}

function b64UrlEncodeBytes(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function b64UrlDecodeBytes(seg) {
  const padLen = (4 - (seg.length % 4)) % 4;
  const b64 = (seg + "=".repeat(padLen)).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

export function generateCsprngSecretBrowser(numBytes = 48) {
  const arr = new Uint8Array(Math.max(32, numBytes));
  globalThis.crypto.getRandomValues(arr);
  return b64UrlEncodeBytes(arr);
}

function algToSubtleHash(algUpper) {
  if (algUpper === "HS256") return "SHA-256";
  if (algUpper === "HS384") return "SHA-384";
  if (algUpper === "HS512") return "SHA-512";
  return null;
}

export async function signJwtHsBrowser(payload, secret, alg = "HS256", extraHeaders = {}) {
  const algUpper = String(alg || "HS256").toUpperCase();
  const hashName = algToSubtleHash(algUpper);
  if (!hashName) throw new Error(`Unsupported HMAC algorithm: ${alg}`);
  const enc = new TextEncoder();
  const header = { alg: algUpper, typ: "JWT", ...extraHeaders };
  const hSeg = b64UrlEncodeBytes(enc.encode(JSON.stringify(header)));
  const pSeg = b64UrlEncodeBytes(enc.encode(JSON.stringify(payload)));
  const signingInput = enc.encode(`${hSeg}.${pSeg}`);
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: hashName },
    false,
    ["sign"]
  );
  const sigBuf = await globalThis.crypto.subtle.sign("HMAC", key, signingInput);
  return `${hSeg}.${pSeg}.${b64UrlEncodeBytes(new Uint8Array(sigBuf))}`;
}

export async function verifyJwtHsBrowser(token, secret) {
  const parts = String(token || "").trim().split(".");
  if (parts.length !== 3 || !parts[2]) return false;
  const dec = new TextDecoder();
  const header = JSON.parse(dec.decode(b64UrlDecodeBytes(parts[0])));
  const hashName = algToSubtleHash(String(header.alg || "").toUpperCase());
  if (!hashName) return false;
  const enc = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: hashName },
    false,
    ["verify"]
  );
  const actualSig = b64UrlDecodeBytes(parts[2]);
  return globalThis.crypto.subtle.verify("HMAC", key, actualSig, enc.encode(`${parts[0]}.${parts[1]}`));
}

export async function auditJwtBrowser(rawToken, hmacSecret = "", nowEpoch = null) {
  let cleaned = String(rawToken || "").trim();
  if (cleaned.toLowerCase().startsWith("bearer ")) cleaned = cleaned.slice(7).trim();
  const parts = cleaned.split(".");
  if (parts.length !== 2 && parts.length !== 3) {
    throw new Error("Invalid JWT format: expected header.payload[.signature].");
  }
  const dec = new TextDecoder();
  const header = JSON.parse(dec.decode(b64UrlDecodeBytes(parts[0])));
  const payload = JSON.parse(dec.decode(b64UrlDecodeBytes(parts[1])));
  const sigStr = parts.length === 3 ? parts[2] : "";
  const signaturePresent = Boolean(sigStr);
  const findings = [];

  const alg = String(header.alg || "").trim();
  const algUpper = alg.toUpperCase();

  if (algUpper === "NONE" || !signaturePresent) {
    findings.push({
      severity: "CRITICAL",
      code: "JWT_ALG_NONE_OR_UNSIGNED",
      detail: `Token uses alg='${alg}' or omits signature segment — enables trivial claim forgery.`,
      remediation: "Enforce a strict server-side algorithm allowlist (e.g. ['RS256'] or ['HS256']).",
    });
  }

  for (const hdrKey of ["jku", "x5u", "jwk"]) {
    if (hdrKey in header) {
      findings.push({
        severity: "CRITICAL",
        code: "JWT_UNTRUSTED_KEY_HEADER",
        detail: `JWT header includes '${hdrKey}', risking attacker JWKS injection or SSRF.`,
        remediation: "Ignore token-supplied key URLs; resolve keys from a pinned server JWKS store.",
      });
    }
  }

  const kid = String(header.kid || "");
  if (kid && (kid.includes("../") || kid.includes("..\\") || kid.includes("'") || kid.includes(";"))) {
    findings.push({
      severity: "CRITICAL",
      code: "JWT_KID_INJECTION_RISK",
      detail: `Suspicious 'kid' header (${kid}) contains path-traversal or SQL/shell metacharacters.`,
      remediation: "Restrict 'kid' to strict alphanumeric key IDs.",
    });
  }

  let crackedWeakSecret = null;
  let signatureVerified = null;
  if (algToSubtleHash(algUpper) && signaturePresent) {
    for (const candidate of WEAK_DEFAULT_SECRETS) {
      if (await verifyJwtHsBrowser(cleaned, candidate)) {
        crackedWeakSecret = candidate;
        findings.push({
          severity: "CRITICAL",
          code: "JWT_WEAK_DEFAULT_SECRET_CRACKED",
          detail: `Token is signed with default secret '${candidate}' — attackers can forge admin tokens offline!`,
          remediation: "Rotate immediately to a >=256-bit CSPRNG secret.",
        });
        break;
      }
    }
    if (hmacSecret) {
      signatureVerified = await verifyJwtHsBrowser(cleaned, hmacSecret);
      const minBytes = algUpper === "HS512" ? 64 : algUpper === "HS384" ? 48 : 32;
      const actualBytes = new TextEncoder().encode(hmacSecret).length;
      if (actualBytes < minBytes) {
        findings.push({
          severity: "HIGH",
          code: "JWT_SECRET_BELOW_RFC7518_ENTROPY",
          detail: `Provided ${algUpper} secret is ${actualBytes} bytes (< ${minBytes}-byte RFC 7518 minimum).`,
          remediation: `Generate at least ${minBytes} random bytes for ${algUpper}.`,
        });
      }
    }
  }

  const now = nowEpoch != null ? Number(nowEpoch) : Math.floor(Date.now() / 1000);
  if (payload.exp == null) {
    findings.push({
      severity: "HIGH",
      code: "JWT_MISSING_EXP_IMMORTAL_TOKEN",
      detail: "Payload omits 'exp' claim — leaked tokens remain valid indefinitely.",
      remediation: "Set short-lived 'exp' (5–15 minutes) on access tokens.",
    });
  } else if (typeof payload.exp === "number") {
    if (payload.exp < now) {
      findings.push({
        severity: "INFO",
        code: "JWT_TOKEN_EXPIRED",
        detail: `Token expired ${Math.floor(now - payload.exp)}s ago (exp=${payload.exp}).`,
        remediation: "Refresh access token via OAuth2 refresh grant.",
      });
    }
    if (typeof payload.iat === "number" && payload.exp - payload.iat > 86400 * 30) {
      findings.push({
        severity: "WARN",
        code: "JWT_EXCESSIVE_TTL",
        detail: `Token TTL spans ${((payload.exp - payload.iat) / 86400).toFixed(1)} days (>30 days).`,
        remediation: "Keep access token TTL <= 1 hour.",
      });
    }
  }

  for (const reqClaim of ["iss", "aud", "sub"]) {
    if (!(reqClaim in payload)) {
      findings.push({
        severity: "WARN",
        code: `JWT_MISSING_${reqClaim.toUpperCase()}`,
        detail: `Payload omits '${reqClaim}', weakening cross-service audience/issuer validation.`,
        remediation: `Include and verify '${reqClaim}' on every API endpoint.`,
      });
    }
  }

  for (const key of Object.keys(payload)) {
    if (SENSITIVE_CLAIM_KEYS.has(key.toLowerCase())) {
      findings.push({
        severity: "CRITICAL",
        code: "JWT_SENSITIVE_PII_OR_SECRET_IN_CLAIM",
        detail: `Plaintext Base64URL claim '${key}' exposes secret/PII to any client or access log.`,
        remediation: "Remove secrets and raw PII from JWS payloads; use opaque references or JWE.",
      });
    }
  }

  const penalty = findings.reduce(
    (acc, f) => acc + (f.severity === "CRITICAL" ? 35 : f.severity === "HIGH" ? 16 : f.severity === "WARN" ? 6 : 1),
    0
  );
  const securityScore = Math.max(0, Math.min(100, 100 - penalty));

  const markdownReport = [
    `# JwtAuth RFC 8725 Security Audit — Score: ${securityScore}/100 (alg=${alg})`,
    "",
    `- Signature Present: ${signaturePresent} · Verified: ${signatureVerified ?? "N/A"} · Weak Secret Cracked: ${crackedWeakSecret || "No"}`,
    "",
    "## Decoded Header & Payload",
    JSON.stringify({ header, payload }, null, 2),
    "",
    "## Security Findings",
    ...(findings.length
      ? findings.map((f) => `- [${f.severity}] ${f.code}: ${f.detail} (Fix: ${f.remediation})`)
      : ["- Passed all RFC 7518 & RFC 8725 JWT security checks!"]),
  ].join("\n");

  return {
    header,
    payload,
    signaturePresent,
    signatureVerified,
    crackedWeakSecret,
    securityScore,
    findings,
    markdownReport,
  };
}
