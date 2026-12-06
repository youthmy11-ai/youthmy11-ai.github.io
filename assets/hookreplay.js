/**
 * HookReplay & Webhook HMAC Studio — Client-Side WebCrypto Engine (Web App #16)
 * 100% Zero-Backend HMAC-SHA256 Signer, Verifier, Secret Redactor & cURL Builder
 */

import { validateLicenseKeyFormat } from "./checkout.js";

export const WEBHOOK_PROVIDERS = Object.freeze({
  stripe: {
    id: "stripe",
    label: "Stripe (Stripe-Signature: t=...,v1=...)",
    headerName: "Stripe-Signature",
  },
  github: {
    id: "github",
    label: "GitHub (X-Hub-Signature-256: sha256=...)",
    headerName: "X-Hub-Signature-256",
  },
  lemonsqueezy: {
    id: "lemonsqueezy",
    label: "Lemon Squeezy / Whop Hex (X-Signature)",
    headerName: "X-Signature",
  },
  shopify: {
    id: "shopify",
    label: "Shopify Base64 (X-Shopify-Hmac-Sha256)",
    headerName: "X-Shopify-Hmac-Sha256",
  },
});

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function bytesToBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function constantTimeEquals(a, b) {
  const s1 = String(a || "");
  const s2 = String(b || "");
  if (s1.length !== s2.length) return false;
  let diff = 0;
  for (let i = 0; i < s1.length; i += 1) {
    diff |= s1.charCodeAt(i) ^ s2.charCodeAt(i);
  }
  return diff === 0;
}

async function hmacSha256Raw(secret, message) {
  const enc = new TextEncoder();
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "raw",
    enc.encode(String(secret || "")),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await globalThis.crypto.subtle.sign("HMAC", cryptoKey, enc.encode(String(message || "")));
  return new Uint8Array(sigBuf);
}

export async function signWebhookBrowser(provider, secret, rawBody, timestampSec = null) {
  const prov = String(provider || "stripe").trim().toLowerCase();
  const body = String(rawBody ?? "");
  const sec = String(secret || "");

  if (prov === "stripe") {
    const ts = timestampSec !== null ? Math.floor(Number(timestampSec)) : Math.floor(Date.now() / 1000);
    const mac = await hmacSha256Raw(sec, `${ts}.${body}`);
    return {
      provider: "stripe",
      headerName: "Stripe-Signature",
      signature: `t=${ts},v1=${bytesToHex(mac)}`,
      timestamp: ts,
    };
  }

  if (prov === "github") {
    const mac = await hmacSha256Raw(sec, body);
    return {
      provider: "github",
      headerName: "X-Hub-Signature-256",
      signature: `sha256=${bytesToHex(mac)}`,
      timestamp: null,
    };
  }

  if (prov === "shopify") {
    const mac = await hmacSha256Raw(sec, body);
    return {
      provider: "shopify",
      headerName: "X-Shopify-Hmac-Sha256",
      signature: bytesToBase64(mac),
      timestamp: null,
    };
  }

  const mac = await hmacSha256Raw(sec, body);
  return {
    provider: prov,
    headerName: "X-Signature",
    signature: bytesToHex(mac),
    timestamp: null,
  };
}

export async function verifyWebhookBrowser(
  provider,
  secret,
  rawBody,
  signatureHeader,
  { toleranceSec = 300, nowSec = null } = {}
) {
  const prov = String(provider || "stripe").trim().toLowerCase();
  const provided = String(signatureHeader || "").trim();
  if (!secret) {
    return { valid: false, provider: prov, headerName: "", computed: "", reason: "Signing secret is empty." };
  }
  if (!provided) {
    return { valid: false, provider: prov, headerName: "", computed: "", reason: "Signature header is empty." };
  }

  if (prov === "stripe") {
    const kv = {};
    for (const part of provided.split(",")) {
      const idx = part.indexOf("=");
      if (idx === -1) continue;
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      if (!kv[k]) kv[k] = [];
      kv[k].push(v);
    }
    const tsStr = kv.t?.[0];
    const v1List = kv.v1 || [];
    if (!tsStr || !/^\d+$/.test(tsStr) || v1List.length === 0) {
      return {
        valid: false,
        provider: "stripe",
        headerName: "Stripe-Signature",
        computed: "",
        reason: "Malformed Stripe-Signature (expected t=...,v1=...).",
      };
    }
    const ts = Number(tsStr);
    const signed = await signWebhookBrowser("stripe", secret, rawBody, ts);
    const expectedV1 = signed.signature.split(",v1=")[1];
    const matched = v1List.some((c) => constantTimeEquals(c.toLowerCase(), expectedV1.toLowerCase()));
    const refNow = nowSec !== null ? Number(nowSec) : Math.floor(Date.now() / 1000);
    const skewSec = Math.abs(refNow - ts);

    if (!matched) {
      return {
        valid: false,
        provider: "stripe",
        headerName: "Stripe-Signature",
        computed: signed.signature,
        skewSec,
        reason: "HMAC-SHA256 v1 digest mismatch.",
      };
    }
    if (toleranceSec > 0 && skewSec > toleranceSec) {
      return {
        valid: false,
        provider: "stripe",
        headerName: "Stripe-Signature",
        computed: signed.signature,
        skewSec,
        reason: `Signature valid, but timestamp skew (${skewSec}s) exceeds ${toleranceSec}s window.`,
      };
    }
    return {
      valid: true,
      provider: "stripe",
      headerName: "Stripe-Signature",
      computed: signed.signature,
      skewSec,
      reason: "Valid Stripe HMAC-SHA256 signature within replay window.",
    };
  }

  const signed = await signWebhookBrowser(prov, secret, rawBody);
  const ok =
    prov === "shopify"
      ? constantTimeEquals(provided, signed.signature)
      : constantTimeEquals(provided.toLowerCase(), signed.signature.toLowerCase());
  return {
    valid: ok,
    provider: prov,
    headerName: signed.headerName,
    computed: signed.signature,
    skewSec: null,
    reason: ok ? `Valid ${prov} HMAC-SHA256 signature.` : `Signature mismatch for ${prov}.`,
  };
}

export function redactWebhookSecrets(rawBody = "") {
  return String(rawBody || "")
    .replace(/\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g, "[REDACTED_OPENAI_KEY]")
    .replace(/\bwhsec_[A-Za-z0-9_-]{16,}\b/g, "[REDACTED_STRIPE_WHSEC]")
    .replace(/\bgh[pousr]_[A-Za-z0-9]{24,}\b/g, "[REDACTED_GITHUB_TOKEN]");
}

export function buildWebhookCurlCommand(targetUrl, headerName, signature, rawBody) {
  const url = String(targetUrl || "http://127.0.0.1:8787/webhooks/incoming").trim();
  const safeBody = String(rawBody || "").replace(/'/g, "'\"'\"'");
  return [
    `curl -X POST ${JSON.stringify(url)}`,
    `  -H "Content-Type: application/json"`,
    `  -H ${JSON.stringify(`${headerName}: ${signature}`)}`,
    `  --data-raw '${safeBody}'`,
  ].join(" \\\n");
}

export function isHookReplayPro(licenseKey = "") {
  const upper = String(licenseKey || "").trim().toUpperCase();
  return (
    validateLicenseKeyFormat(upper) &&
    (upper.startsWith("FS-PRO-HR-") || upper.startsWith("FS-PRO-BUNDLE-"))
  );
}
