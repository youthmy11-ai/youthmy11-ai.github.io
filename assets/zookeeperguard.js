import { validateLicenseKeyFormat } from "./checkout.js";

export function isZookeeperGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-ZK-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const ETCD_INSECURE_2379_RE = /(?:http:\/\/0\.0\.0\.0:2379|--client-cert-auth\s*=\s*false)/i;
const ZK_WORLD_ANYONE_ACL_RE = /(?:world:anyone|OPEN_ACL_UNSAFE|Ids\.OPEN_ACL_UNSAFE)/i;
const ZK_WILDCARD_4LW_RE = /4lw\.commands\.whitelist\s*=\s*(?:\*|[^\r\n]*(?:\benvi\b|\bdump\b|\bwchp\b))/i;
const ETCD_AUTO_TLS_OR_PLAINTEXT_2181_RE = /(?:--(?:peer-)?auto-tls(?:\s*=\s*true|\b)|(?:^|[^e])clientPort\s*=\s*2181)/im;

export function buildHardenedZookeeperBlueprintBrowser() {
  return `secureClientPort=2281
authProvider.1=org.apache.zookeeper.server.auth.SASLAuthenticationProvider
4lw.commands.whitelist=ruok,srvr
# setAcl /brokers sasl:kafka_broker:cdrwa
# etcd --listen-client-urls=https://127.0.0.1:2379 --client-cert-auth=true --peer-client-cert-auth=true --encryption-provider-config=/etc/kubernetes/enc.yaml`;
}

export function auditZookeeperCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (ETCD_INSECURE_2379_RE.test(raw)) {
    findings.push({
      ruleId: "ZK_ETCD_HTTP_2379_OR_CLIENT_CERT_AUTH_DISABLED",
      severity: "critical",
      title: "etcd listens on plaintext `http://0.0.0.0:2379` or sets `--client-cert-auth=false`, exposing all Kubernetes `Secret` objects!",
      remediation: "Bind `https://127.0.0.1:2379` (or private control-plane IP) and enforce `--client-cert-auth=true` + `--peer-client-cert-auth=true`.",
    });
  }

  if (ZK_WORLD_ANYONE_ACL_RE.test(raw)) {
    findings.push({
      ruleId: "ZK_WORLD_ANYONE_OPEN_ACL_UNSAFE_ZNODE",
      severity: "critical",
      title: "ZooKeeper sets `world:anyone` / `OPEN_ACL_UNSAFE`, allowing unauthenticated znode metadata overwrite & leader hijack!",
      remediation: "Enforce `SASLAuthenticationProvider` / mutual TLS (`x509`) ACLs and remove `world:anyone`.",
    });
  }

  if (ZK_WILDCARD_4LW_RE.test(raw)) {
    findings.push({
      ruleId: "ZK_WILDCARD_4LW_COMMANDS_ENVI_DUMP_EXPOSED",
      severity: "high",
      title: "`zoo.cfg` sets `4lw.commands.whitelist=*` (exposing `envi` JVM env secrets, `dump` session IDs & `wchp` watches)!",
      remediation: "Restrict `4lw.commands.whitelist=ruok,srvr` or migrate health checks to the AdminServer.",
    });
  }

  if (ETCD_AUTO_TLS_OR_PLAINTEXT_2181_RE.test(raw)) {
    findings.push({
      ruleId: "ZK_ETCD_AUTO_TLS_SELF_SIGNED_OR_PLAINTEXT_CLIENT_PORT",
      severity: "medium",
      title: "etcd enables `--auto-tls` (ephemeral untrusted certs) or ZooKeeper exposes plaintext `clientPort=2181` without `secureClientPort`!",
      remediation: "Disable `--auto-tls` in favor of PKI-issued certificates and replace `clientPort=2181` with TLS `secureClientPort=2281`.",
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
    safeBlueprint: buildHardenedZookeeperBlueprintBrowser(),
  };
}
