import { validateLicenseKeyFormat } from "./checkout.js";

export function isSshGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-SH-") || upper.startsWith("FS-PRO-BUNDLE-");
}

export function buildHardenedSshdConfBrowser() {
  return `# SshGuard CIS Level-2 OpenSSH 9+ Drop-In (/etc/ssh/sshd_config.d/99-hardened.conf)
Protocol 2
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
LoginGraceTime 20
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
ClientAliveInterval 300
ClientAliveCountMax 2
KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com`;
}

export function auditSshdConfigBrowser(rawConf) {
  const lines = String(rawConf || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"));
  const text = lines.join("\n");
  const findings = [];

  if (
    /^PermitRootLogin\s+(?:yes|without-password|prohibit-password)\b/im.test(text) ||
    !/^PermitRootLogin\s+no\b/im.test(text)
  ) {
    findings.push({
      ruleId: "SSH_ROOT_LOGIN_NOT_DISABLED",
      severity: "critical",
      title: "PermitRootLogin is not explicitly set to 'no' (allows direct UID 0 targeting without sudo audit trail)",
      remediation: "Set 'PermitRootLogin no' and require named non-root users with sudo.",
    });
  }

  if (/^PasswordAuthentication\s+yes\b/im.test(text) || !/^PasswordAuthentication\s+no\b/im.test(text)) {
    findings.push({
      ruleId: "SSH_PASSWORD_AUTH_ENABLED",
      severity: "critical",
      title: "PasswordAuthentication is enabled or defaulted (exposes port 22 to global credential-stuffing botnets)",
      remediation: "Set 'PasswordAuthentication no' and 'KbdInteractiveAuthentication no'; enforce Ed25519/FIDO2 keys.",
    });
  }

  if (/^PermitEmptyPasswords\s+yes\b/im.test(text)) {
    findings.push({
      ruleId: "SSH_EMPTY_PASSWORDS_PERMITTED",
      severity: "critical",
      title: "PermitEmptyPasswords is set to 'yes'!",
      remediation: "Set 'PermitEmptyPasswords no' immediately.",
    });
  }

  const triesMatch = text.match(/^MaxAuthTries\s+(\d+)/im);
  if (!triesMatch || Number.parseInt(triesMatch[1], 10) > 4) {
    findings.push({
      ruleId: "SSH_HIGH_MAX_AUTH_TRIES",
      severity: "high",
      title: "MaxAuthTries is missing or > 4 (CIS Benchmark recommends <= 4 to throttle key/auth enumeration)",
      remediation: "Set 'MaxAuthTries 3' and 'LoginGraceTime 20'.",
    });
  }

  if (!/^X11Forwarding\s+no\b/im.test(text) || !/^AllowTcpForwarding\s+no\b/im.test(text)) {
    findings.push({
      ruleId: "SSH_FORWARDING_TUNNELS_EXPOSED",
      severity: "medium",
      title: "X11Forwarding or AllowTcpForwarding is not disabled (enables post-compromise VPC lateral pivoting)",
      remediation: "Set 'X11Forwarding no', 'AllowTcpForwarding no', and 'AllowAgentForwarding no' on non-bastion hosts.",
    });
  }

  if (/\b(?:ssh-dss|ssh-rsa|diffie-hellman-group1-sha1|3des-cbc|arcfour)\b/i.test(text)) {
    findings.push({
      ruleId: "SSH_LEGACY_WEAK_CRYPTO",
      severity: "high",
      title: "Deprecated SHA-1 / DSA / CBC weak cryptographic algorithm detected in SSH config or authorized_keys",
      remediation: "Migrate to ssh-ed25519 / sk-ssh-ed25519@openssh.com and chacha20-poly1305 / curve25519-sha256.",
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
    hardenedSshdConf: buildHardenedSshdConfBrowser(),
  };
}
