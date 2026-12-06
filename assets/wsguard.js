import { validateLicenseKeyFormat } from "./checkout.js";

export function isWsGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-WS-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const WS_SERVER_RE = /(?:new\s+WebSocketServer|new\s+Server\s*\(|SocketIO|@app\.websocket|handleUpgrade\s*\()/;
const SAFE_ORIGIN_RE = /(?:ALLOWED_WS_ORIGINS\.has\s*\(\s*req\.headers\.origin|cors\s*:\s*\{\s*origin\s*:\s*\[|originAllowlist\.includes)/;
const WILDCARD_CORS_RE = /cors\s*:\s*\{\s*origin\s*:\s*(?:['"]\*['"]|true)\b/;
const CLEARTEXT_OR_QUERY_TOKEN_RE = /(?:['"`]ws:\/\/(?!localhost|127\.0\.0\.1)|[?&](?:token|jwt|access_token)=|searchParams\.get\s*\(\s*['"](?:token|jwt|access_token)['"]\s*\))/i;
const MAX_PAYLOAD_RE = /\b(?:maxPayload|maxHttpBufferSize|max_size)\s*[:=]/;
const UNAUTH_ROOM_JOIN_RE = /\b(?:socket\.join|ws\.subscribe)\s*\(\s*(?:data|msg|payload|JSON\.parse)[^)]*\)/;
const HEARTBEAT_RE = /\b(?:ws\.ping\s*\(|pingInterval|pingTimeout|isAlive)\b/;

export function buildHardenedWsBlueprintBrowser() {
  return `// Hardened WebSocket Gateway (Strict Origin Allowlist + 64KB maxPayload + One-Time Ticket + Ping Eviction)
import { WebSocketServer } from "ws";

const ALLOWED_WS_ORIGINS = new Set(["https://app.acme.io"]);
const wss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });

httpServer.on("upgrade", async (req, socket, head) => {
  if (!ALLOWED_WS_ORIGINS.has(req.headers.origin || "")) {
    socket.write("HTTP/1.1 403 Forbidden\\r\\n\\r\\n");
    return socket.destroy();
  }
  const verifiedSession = await consumeSingleUseWsTicket(req.headers["sec-websocket-protocol"]);
  if (!verifiedSession) return socket.destroy();
  wss.handleUpgrade(req, socket, head, (ws) => {
    ws.isAlive = true;
    ws.on("pong", () => { ws.isAlive = true; });
    ws.ping();
    wss.emit("connection", ws, verifiedSession);
  });
});`;
}

export function auditWsCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?<!:)\/\/.*$/, ""))
    .join("\n");

  const findings = [];
  const hasWs = WS_SERVER_RE.test(active);

  if (hasWs && (WILDCARD_CORS_RE.test(active) || !SAFE_ORIGIN_RE.test(active))) {
    findings.push({
      ruleId: "WS_MISSING_ORIGIN_CHECK_CSWSH",
      severity: "critical",
      title: "WebSocket / Socket.IO upgrade lacks strict `Origin` allowlist (`cors: { origin: '*' }` or unverified `req.headers.origin`) — Cross-Site WebSocket Hijacking (`CSWSH`)!",
      remediation: "Reject HTTP `Upgrade` requests unless `req.headers.origin` matches an explicit `Set` of production HTTPS origins.",
    });
  }

  if (CLEARTEXT_OR_QUERY_TOKEN_RE.test(active)) {
    findings.push({
      ruleId: "WS_CLEARTEXT_WS_OR_QUERY_TOKEN_LEAK",
      severity: "critical",
      title: "Cleartext `ws://` endpoint or bearer JWT passed in WebSocket URL query string (`?token=...`) — leaks credentials into proxy & CDN access logs!",
      remediation: "Enforce `wss://` TLS and exchange a short-lived single-use opaque ticket via `Sec-WebSocket-Protocol` or first encrypted frame.",
    });
  }

  if (hasWs && !MAX_PAYLOAD_RE.test(active)) {
    findings.push({
      ruleId: "WS_MISSING_MAX_PAYLOAD_OOM_BOMB",
      severity: "high",
      title: "WebSocket server omits `maxPayload` / `maxHttpBufferSize` frame ceiling — a single oversized frame can OOM-crash the worker process!",
      remediation: "Configure explicit `maxPayload: 64 * 1024` (or `maxHttpBufferSize: 65536` in Socket.IO) on server initialization.",
    });
  }

  if (UNAUTH_ROOM_JOIN_RE.test(active)) {
    findings.push({
      ruleId: "WS_UNAUTHENTICATED_ROOM_JOIN_BROADCAST",
      severity: "high",
      title: "Client-controlled `msg.tenantRoom` passed directly to `socket.join()` — cross-tenant real-time event eavesdropping!",
      remediation: "Bind room subscriptions exclusively to server-verified session claims (`tenant:${verifiedSession.tenantId}`).",
    });
  }

  if (hasWs && !HEARTBEAT_RE.test(active)) {
    findings.push({
      ruleId: "WS_MISSING_HEARTBEAT_PING_TIMEOUT",
      severity: "medium",
      title: "WebSocket gateway lacks `ping()` / `pong` dead-peer heartbeat — half-open mobile sockets exhaust server file descriptors",
      remediation: "Run a 30s `ws.ping()` heartbeat interval and `terminate()` sockets that miss a `pong` cycle.",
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
    hardenedWs: buildHardenedWsBlueprintBrowser(),
  };
}
