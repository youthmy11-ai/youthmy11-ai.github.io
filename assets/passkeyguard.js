import { validateLicenseKeyFormat } from "./checkout.js";

export function isPasskeyGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-PK-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const BAD_RPID_SCHEME_RE = /rpID\s*[:=]\s*['"]https?:\/\//i;
const ORIGIN_REFLECT_WEBAUTHN_RE = /expectedOrigin\s*[:=]\s*(?:req\.headers\.origin|request\.headers)/i;
const UV_DISCOURAGED_RE = /(?:userVerification\s*[:=]\s*['"]discouraged['"]|requireUserVerification\s*[:=]\s*false)/i;
const STATIC_CHALLENGE_RE = /challenge\s*[:=]\s*['"][A-Za-z0-9_-]{4,28}['"]/;
const MISSING_RS257_RE = /(?:supportedAlgorithmIDs|pubKeyCredParams)[\s\S]{0,120}?-\s*7\b/;
const HAS_RS257_RE = /-\s*257\b/;
const CHALLENGE_DELETE_RE = /(?:getDel|del\(|delete\(|pop\()/i;
const VERIFY_CALL_RE = /verify(?:Authentication|Registration)Response/i;

export function buildHardenedPasskeyBlueprintBrowser() {
  return `export async function beginPasskeyLogin(redis, sessionId, cryptoObj) {
  const bytes = cryptoObj.getRandomValues(new Uint8Array(32));
  const challenge = btoa(String.fromCharCode(...bytes)).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
  await redis.set(\`webauthn:chal:\${sessionId}\`, challenge, { EX: 300 });
  return {
    rpID: "app.acme.io",
    challenge,
    timeout: 60000,
    userVerification: "required",
    supportedAlgorithmIDs: [-7, -257, -8],
  };
}

export async function finishPasskeyLogin(redis, sessionId, response, savedAuthenticator, verifyAuthenticationResponse) {
  const challenge = await redis.getDel(\`webauthn:chal:\${sessionId}\`);
  if (!challenge) throw new Error("Expired or replayed WebAuthn challenge");
  return verifyAuthenticationResponse({
    response,
    expectedChallenge: challenge,
    expectedOrigin: "https://app.acme.io",
    expectedRPID: "app.acme.io",
    requireUserVerification: true,
    authenticator: savedAuthenticator,
  });
}`;
}

export function auditPasskeyCodeBrowser(rawText) {
  const active = String(rawText || "")
    .split(/\r?\n/)
    .filter((ln) => {
      const s = ln.trim();
      return !s.startsWith("//") && !s.startsWith("#");
    })
    .map((ln) => ln.replace(/(?<!:)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (ORIGIN_REFLECT_WEBAUTHN_RE.test(active)) {
    findings.push({
      ruleId: "PK_DYNAMIC_EXPECTED_ORIGIN_PHISHING_BYPASS",
      severity: "critical",
      title: "`expectedOrigin` reads `req.headers.origin` dynamically — completely defeats WebAuthn anti-phishing origin binding!",
      remediation: "Pin `expectedOrigin` to an immutable server constant (`'https://app.acme.io'`) and set `expectedRPID`.",
    });
  }

  if (BAD_RPID_SCHEME_RE.test(active)) {
    findings.push({
      ruleId: "PK_INVALID_RPID_CONTAINS_URL_SCHEME",
      severity: "high",
      title: "`rpID` contains `http://` or `https://` scheme — WebAuthn `rpId` must be a bare registrable domain (`app.acme.io`)",
      remediation: "Strip protocol and port from `rpID` (`rpID: 'app.acme.io'`).",
    });
  }

  if (STATIC_CHALLENGE_RE.test(active) || (VERIFY_CALL_RE.test(active) && !CHALLENGE_DELETE_RE.test(active))) {
    findings.push({
      ruleId: "PK_STATIC_OR_REPLAYABLE_CHALLENGE",
      severity: "critical",
      title: "Static challenge literal or missing atomic `getDel` one-time challenge consumption allows assertion replay!",
      remediation: "Generate >=32 CSPRNG bytes per ceremony and atomically delete (`redis.getDel`) the challenge on verification.",
    });
  }

  if (UV_DISCOURAGED_RE.test(active)) {
    findings.push({
      ruleId: "PK_USER_VERIFICATION_DISABLED",
      severity: "high",
      title: "`userVerification: 'discouraged'` or `requireUserVerification: false` skips biometric/PIN verification (`UV=0`)",
      remediation: "Enforce `userVerification: 'required'` and `requireUserVerification: true`.",
    });
  }

  if (MISSING_RS257_RE.test(active) && !HAS_RS257_RE.test(active)) {
    findings.push({
      ruleId: "PK_MISSING_RS256_BREAKS_WINDOWS_HELLO",
      severity: "medium",
      title: "COSE algorithm `-257` (`RS256`) omitted alongside `-7` (`ES256`) — breaks Windows Hello TPM passkey registration",
      remediation: "Include `[-7, -257, -8]` (`ES256`, `RS256`, `EdDSA`) in `supportedAlgorithmIDs`.",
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
    hardenedPasskeyCode: buildHardenedPasskeyBlueprintBrowser(),
  };
}
