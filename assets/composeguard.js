import { validateLicenseKeyFormat } from "./checkout.js";

const SENSITIVE_DB_PORTS = new Set(["5432", "3306", "6379", "27017", "9200", "8123", "5672", "11211", "2375"]);
const SECRET_ENV_REGEX =
  /(?:PASSWORD|SECRET|API_KEY|PRIVATE_KEY|ACCESS_TOKEN|AUTH_TOKEN|JWT_SECRET|OPENAI_API_KEY|STRIPE_SECRET)\s*[:=]\s*['"]?([A-Za-z0-9_./+=-]{6,})/i;

export function isComposeGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-CG-") || upper.startsWith("FS-PRO-BUNDLE-");
}

function finalizeReport(specType, findings, hardenedOutput) {
  const penalty = findings.reduce(
    (acc, f) => acc + (f.severity === "CRITICAL" ? 30 : f.severity === "HIGH" ? 16 : f.severity === "WARN" ? 7 : 2),
    0
  );
  const securityScore = Math.max(0, Math.min(100, 100 - penalty));
  const markdownReport = [
    `# ComposeGuard CIS Container Audit — Score: ${securityScore}/100 (${specType})`,
    "",
    `- **Findings**: ${findings.length}`,
    "",
    "## Container & VPS Firewall Findings",
    ...(findings.length
      ? findings.map((f) => `- **[${f.severity}] \`${f.code}\`**: ${f.detail} *Fix*: ${f.remediation}`)
      : ["- Clean container specification — passed all CIS & UFW-bypass checks!"]),
  ].join("\n");
  return { specType, securityScore, findings, hardenedOutput, markdownReport };
}

export function auditContainerSpecBrowser(rawText) {
  const text = String(rawText || "").replace(/^\uFEFF/, "");
  const isDockerfile = /^\s*FROM\s+\S+/im.test(text);

  if (isDockerfile) {
    const findings = [];
    const lines = text.split(/\r?\n/);
    let hasUser = false;
    let lastUser = "";
    let hasHealthcheck = false;

    lines.forEach((rawLine, idx) => {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) return;
      const upper = line.toUpperCase();
      if (upper.startsWith("FROM ")) {
        const img = line.split(/\s+/)[1] || "";
        if ((!img.includes(":") && !img.includes("@") && img.toLowerCase() !== "scratch") || img.toLowerCase().endsWith(":latest")) {
          findings.push({
            severity: "WARN",
            code: "FLOATING_LATEST_IMAGE_TAG",
            detail: `Line ${idx + 1}: Base image '${img}' uses unpinned or ':latest' tag.`,
            remediation: "Pin an explicit version + digest.",
          });
        }
      } else if (upper.startsWith("USER ")) {
        hasUser = true;
        lastUser = line.slice(5).trim();
      } else if (upper.startsWith("HEALTHCHECK ")) {
        hasHealthcheck = true;
      } else if ((upper.startsWith("ENV ") || upper.startsWith("ARG ")) && SECRET_ENV_REGEX.test(line) && !line.includes("${")) {
        findings.push({
          severity: "CRITICAL",
          code: "BAKED_IMAGE_LAYER_SECRET",
          detail: `Line ${idx + 1}: Hardcoded credential in ENV/ARG persists forever in image history.`,
          remediation: "Use BuildKit RUN --mount=type=secret or runtime env injection.",
        });
      } else if (/curl\s+.*\|\s*(?:sh|bash)/i.test(line)) {
        findings.push({
          severity: "HIGH",
          code: "CURL_PIPE_SHELL_EXEC",
          detail: `Line ${idx + 1}: Piping curl directly into shell risks supply-chain compromise.`,
          remediation: "Verify SHA-256 checksum before executing.",
        });
      }
    });

    if (!hasUser || ["root", "0", "0:0"].includes(lastUser.toLowerCase())) {
      findings.push({
        severity: "HIGH",
        code: "CONTAINER_RUNS_AS_ROOT",
        detail: "Container runs as UID 0 root without a non-root USER instruction.",
        remediation: "Add dedicated user and set USER 10001:10001.",
      });
    }
    if (!hasHealthcheck) {
      findings.push({
        severity: "INFO",
        code: "MISSING_DOCKERFILE_HEALTHCHECK",
        detail: "No HEALTHCHECK instruction defined.",
        remediation: "Add HEALTHCHECK --interval=30s CMD ...",
      });
    }

    const out = [...lines];
    if (!hasUser) {
      out.push(
        "",
        "# [ComposeGuard Auto-Hardening] Drop root privileges",
        "RUN groupadd -r appgroup && useradd -r -g appgroup -u 10001 appuser || adduser -D -u 10001 appuser",
        "USER 10001:10001"
      );
    }
    return finalizeReport("dockerfile", findings, out.join("\n") + "\n");
  }

  const findings = [];
  const lines = text.split(/\r?\n/);
  const hardened = [];

  lines.forEach((rawLine, idx) => {
    const stripped = rawLine.trim();
    let nextLine = rawLine;

    if (/privileged\s*:\s*true/i.test(stripped)) {
      findings.push({
        severity: "CRITICAL",
        code: "PRIVILEGED_CONTAINER_HOST_ROOT",
        detail: `Line ${idx + 1}: privileged: true grants full host kernel/device capabilities.`,
        remediation: "Set privileged: false and drop unnecessary capabilities.",
      });
      nextLine = nextLine.replace(/privileged\s*:\s*true/i, "privileged: false");
    }

    if (stripped.includes("/var/run/docker.sock") && !/:ro['"]?$/.test(stripped)) {
      findings.push({
        severity: "CRITICAL",
        code: "WRITABLE_DOCKER_SOCKET_MOUNT",
        detail: `Line ${idx + 1}: Writable /var/run/docker.sock mount gives root takeover of the host!`,
        remediation: "Use docker-socket-proxy or mount :ro.",
      });
    }

    if (/network_mode\s*:\s*['"]?host['"]?/i.test(stripped)) {
      findings.push({
        severity: "HIGH",
        code: "HOST_NETWORK_NAMESPACE_SHARED",
        detail: `Line ${idx + 1}: network_mode: host bypasses container network isolation.`,
        remediation: "Use an internal bridge network.",
      });
    }

    const mImg = stripped.match(/^image\s*:\s*['"]?([^\s'"]+)['"]?/i);
    if (mImg && (!mImg[1].includes(":") || mImg[1].toLowerCase().endsWith(":latest"))) {
      findings.push({
        severity: "WARN",
        code: "UNPINNED_COMPOSE_IMAGE_TAG",
        detail: `Line ${idx + 1}: Image '${mImg[1]}' uses mutable/latest tag.`,
        remediation: "Pin exact version tags.",
      });
    }

    const mPort = stripped.match(/^-\s*["']?(?:0\.0\.0\.0:)?(\d{2,5}):(\d{2,5})(?:\/tcp)?["']?\s*$/);
    if (mPort) {
      const [, hp, cp] = mPort;
      if (SENSITIVE_DB_PORTS.has(hp) || SENSITIVE_DB_PORTS.has(cp)) {
        findings.push({
          severity: "CRITICAL",
          code: "PUBLIC_DB_PORT_UFW_BYPASS",
          detail: `Line ${idx + 1}: Port ${hp}:${cp} binds 0.0.0.0:${hp} via Docker iptables, bypassing Linux UFW firewalls!`,
          remediation: `Bind strictly to localhost: "127.0.0.1:${hp}:${cp}".`,
        });
        const indent = rawLine.slice(0, rawLine.length - rawLine.trimStart().length);
        nextLine = `${indent}- "127.0.0.1:${hp}:${cp}"`;
      }
    }

    if (SECRET_ENV_REGEX.test(stripped) && !stripped.includes("${")) {
      findings.push({
        severity: "HIGH",
        code: "PLAINTEXT_COMPOSE_SECRET",
        detail: `Line ${idx + 1}: Plaintext credential in compose file risks Git exposure.`,
        remediation: "Reference ${SECRET_VAR} from chmod 600 .env or Docker secrets.",
      });
    }

    hardened.push(nextLine);
  });

  if (!/no-new-privileges/i.test(text)) {
    findings.push({
      severity: "WARN",
      code: "MISSING_NO_NEW_PRIVILEGES",
      detail: "Services omit security_opt: [no-new-privileges:true].",
      remediation: "Add security_opt: [no-new-privileges:true] and cap_drop: [ALL].",
    });
  }
  if (!/mem_limit|limits:/i.test(text)) {
    findings.push({
      severity: "WARN",
      code: "MISSING_MEMORY_CPU_LIMITS",
      detail: "No memory/CPU limits configured — memory leaks can OOM-kill the host VPS.",
      remediation: "Configure deploy.resources.limits.memory.",
    });
  }

  return finalizeReport("compose", findings, hardened.join("\n") + "\n");
}
