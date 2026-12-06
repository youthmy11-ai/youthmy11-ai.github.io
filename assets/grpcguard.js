import { validateLicenseKeyFormat } from "./checkout.js";

export function isGrpcGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-GP-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const DELETED_COMMENT_TAG_RE = /\/\/[^\n]*?=\s*(\d+)\s*;/g;
const ACTIVE_FIELD_TAG_RE = /^\s*(?:optional\s+|repeated\s+)?[A-Za-z0-9_.]+\s+[A-Za-z0-9_]+\s*=\s*(\d+)\s*;/gm;
const RESERVED_TAG_RE = /\breserved\s+([0-9,\s]+);/gi;
const INSECURE_GRPC_RE = /(?:insecure\.NewCredentials|createInsecure|usePlaintext)/i;
const REFLECTION_ON_RE = /(?:reflection\.Register|ProtoReflectionService|addReflection)/i;
const HUGE_MAX_MSG_RE = /MaxRecvMsgSize\s*\(\s*(?:1024\s*\*\s*1024\s*\*\s*(?:[5-9]\d|\d{3,})|[5-9]\d{7,}|\d{9,})/i;
const UNBOUNDED_BYTES_RE = /\brepeated\s+bytes\b/;

export function buildHardenedGrpcBlueprintBrowser() {
  return `syntax = "proto3";
package billing.v1;

message ChargeRequest {
  reserved 2;
  reserved "legacy_cents";
  string customer_id = 1;
  string currency_note = 4;
  int64 amount_minor_units = 5;
}`;
}

export function auditGrpcSpecBrowser(rawText) {
  const text = String(rawText || "");
  const uncommented = text
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("//"))
    .map((ln) => ln.replace(/\/\/.*$/, ""))
    .join("\n");

  const deletedTags = new Set([...text.matchAll(DELETED_COMMENT_TAG_RE)].map((m) => m[1]));
  const activeTags = [...uncommented.matchAll(ACTIVE_FIELD_TAG_RE)].map((m) => m[1]);
  const reservedNums = new Set();
  for (const m of uncommented.matchAll(RESERVED_TAG_RE)) {
    for (const tok of m[1].split(",")) {
      const t = tok.trim();
      if (/^\d+$/.test(t)) reservedNums.add(t);
    }
  }

  const findings = [];
  const reused = activeTags.filter((t) => deletedTags.has(t) && !reservedNums.has(t));
  if (reused.length > 0 || activeTags.length !== new Set(activeTags).size) {
    findings.push({
      ruleId: "GRPC_PROTO_TAG_REUSE_WIRE_CORRUPTION",
      severity: "critical",
      title: "Protobuf retired field number reused without `reserved` guard — causes silent binary wire corruption across microservices!",
      remediation: 'Add `reserved <tag>; reserved "<old_name>";` and assign a brand-new field number.',
    });
  }

  if (INSECURE_GRPC_RE.test(text)) {
    findings.push({
      ruleId: "GRPC_PLAINTEXT_INSECURE_CREDENTIALS",
      severity: "critical",
      title: "gRPC channel/server uses `insecure.NewCredentials()` / `createInsecure()` cleartext HTTP/2",
      remediation: "Enforce mTLS (`credentials.NewTLS`) across internal and edge gRPC services.",
    });
  }

  if (REFLECTION_ON_RE.test(text)) {
    findings.push({
      ruleId: "GRPC_PUBLIC_SERVER_REFLECTION_ENABLED",
      severity: "high",
      title: "gRPC Server Reflection (`reflection.Register`) exposes internal `.proto` service schemas",
      remediation: "Disable reflection in production or restrict to loopback debug sockets.",
    });
  }

  if (HUGE_MAX_MSG_RE.test(text) || UNBOUNDED_BYTES_RE.test(uncommented)) {
    findings.push({
      ruleId: "GRPC_OOM_FRAME_OR_REPEATED_BYTES_RISK",
      severity: "medium",
      title: "Oversized `MaxRecvMsgSize` or unbounded `repeated bytes` exposes workers to OOM frame bombs",
      remediation: "Cap `MaxRecvMsgSize(4 * 1024 * 1024)` and use chunked streaming RPCs.",
    });
  }

  const weights = { critical: 36, high: 18, medium: 10 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    findings,
    hardenedProto: buildHardenedGrpcBlueprintBrowser(),
  };
}
