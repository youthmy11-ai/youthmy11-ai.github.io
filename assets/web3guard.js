import { validateLicenseKeyFormat } from "./checkout.js";

export function isWeb3GuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-WC-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const RAW_ECRECOVER_RE = /\becrecover\s*\(/i;
const ZERO_ADDRESS_GUARD_RE = /(?:address\s*\(\s*0\s*\)|ECDSA\.recover|\.recover\s*\()/i;
const EIP712_DOMAIN_DECL_RE = /\bdomain\s*=\s*\{([^}]+)\}/is;
const SIWE_VERIFY_CALL_RE = /siwe(?:Message)?\.verify\s*\(\s*\{([^}]*)\}/is;
const RAW_DIGEST_NO_NONCE_DEADLINE_RE = /keccak256\s*\(\s*abi\.encode(?:Packed)?\s*\(([^)]*)\)\s*\)/i;

export function buildHardenedWeb3BlueprintBrowser() {
  return `// Hardened OpenZeppelin EIP-712 (chainId + verifyingContract + nonce + deadline) + Pinned SIWE
// Solidity: using ECDSA for bytes32; require(block.timestamp <= deadline, "EXPIRED");
// uint256 currentNonce = nonces[recipient]++;
// address recovered = _hashTypedDataV4(keccak256(abi.encode(CLAIM_TYPEHASH, recipient, amount, currentNonce, deadline))).recover(sig);
// require(recovered != address(0) && recovered == oracleSigner, "UNAUTHORIZED");

export const EIP712_DOMAIN = {
  name: "AcmeVault",
  version: "1",
  chainId: 8453,
  verifyingContract: "0x1111111111111111111111111111111111111111",
};

export async function verifySiweLoginSafe(siweMessage, signature, redis, sessionId) {
  const expectedNonce = await redis.getDel(\`siwe:nonce:\${sessionId}\`);
  if (!expectedNonce) throw new Error("SIWE_NONCE_MISSING_OR_REPLAYED");
  return siweMessage.verify({
    signature,
    domain: "app.acme.io",
    nonce: expectedNonce,
    time: new Date().toISOString(),
  });
}`;
}

export function auditWeb3CodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (RAW_ECRECOVER_RE.test(active) && !ZERO_ADDRESS_GUARD_RE.test(active)) {
    findings.push({
      ruleId: "WC_RAW_ECRECOVER_MISSING_ZERO_ADDR_AND_S_BOUND",
      severity: "critical",
      title: "Raw Solidity `ecrecover()` used without `recovered != address(0)` guard or OpenZeppelin `ECDSA.recover` high-`s` malleability check!",
      remediation: "Use OpenZeppelin `ECDSA.recover(digest, sig)` and explicitly verify `recovered != address(0)`.",
    });
  }

  const domMatch = active.match(EIP712_DOMAIN_DECL_RE);
  if (domMatch && (!domMatch[1].includes("chainId") || !domMatch[1].includes("verifyingContract"))) {
    findings.push({
      ruleId: "WC_EIP712_DOMAIN_MISSING_CHAINID_OR_CONTRACT",
      severity: "critical",
      title: "EIP-712 `domain` omits `chainId` or `verifyingContract` — enables cross-chain & cross-vault signature replay drains!",
      remediation: "Bind every EIP-712 domain separator to both `chainId` and `verifyingContract`.",
    });
  }

  const siweMatch = active.match(SIWE_VERIFY_CALL_RE);
  if (siweMatch && (!siweMatch[1].includes("nonce") || !siweMatch[1].includes("domain"))) {
    findings.push({
      ruleId: "WC_SIWE_VERIFY_MISSING_PINNED_DOMAIN_OR_NONCE",
      severity: "high",
      title: "EIP-4361 `siweMessage.verify()` omits single-use server `nonce` or pinned `domain` — vulnerable to phishing signature replay!",
      remediation: "Consume single-use `nonce` atomically via Redis `getDel` and pass explicit `domain` + `nonce` to `siweMessage.verify()`.",
    });
  }

  const digestMatch = active.match(RAW_DIGEST_NO_NONCE_DEADLINE_RE);
  if (digestMatch && (!digestMatch[1].toLowerCase().includes("nonce") || !digestMatch[1].toLowerCase().includes("deadline"))) {
    findings.push({
      ruleId: "WC_SIGNED_PAYLOAD_MISSING_NONCE_OR_DEADLINE",
      severity: "medium",
      title: "Signed Solidity hash omits per-signer `nonce` or expiration `deadline` (+ `abi.encodePacked` dynamic collision risk)!",
      remediation: "Use EIP-712 struct hashing with `abi.encode(..., nonces[signer]++, deadline)` and `require(block.timestamp <= deadline)`.",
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
    hardenedWeb3: buildHardenedWeb3BlueprintBrowser(),
  };
}
