import { validateLicenseKeyFormat } from "./checkout.js";

export function isDosGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-DO-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const OVERSIZED_BODY_LIMIT_RE = /(?:limit\s*:\s*['"`](?:[2-9]\d|[1-9]\d{2,})\s*mb['"`]|MAX_CONTENT_LENGTH\s*=\s*(?:[5-9]\d|\d{3,})\s*\*\s*1024\s*\*\s*1024)/i;
const UNBOUNDED_PAGINATION_RE = /(?:\b(?:take|limit)\s*[:(]\s*(?:Number|parseInt|int)\s*\(\s*req(?:uest)?\.(?:query|args)\b)/i;
const ZLIB_WITHOUT_MAX_OUTPUT_RE = /\bzlib\.(?:gunzipSync|inflateSync|unzipSync|brotliDecompressSync)\s*\([^)]+\)/i;
const UNLIMITED_IMAGE_PIXELS_RE = /(?:limitInputPixels\s*:\s*false|MAX_IMAGE_PIXELS\s*=\s*None)/i;

export function buildHardenedDosBlueprintBrowser() {
  return `// Hardened 256kb JSON Body Cap + Clamped Pagination (<=100) + Bounded Zlib maxOutputLength + 16MP Pixel Ceiling
import express from "express";
import zlib from "node:zlib";
import sharp from "sharp";

export const jsonBodyGuard = express.json({ limit: "256kb", strict: true });

export function clampPageSize(rawLimit, maxRows = 100) {
  const parsed = Number(rawLimit);
  if (!Number.isFinite(parsed)) return 25;
  return Math.min(Math.max(1, Math.trunc(parsed)), maxRows);
}

export async function processCompressedAvatarSafely(prisma, tenantId, gzBuf, rawLimit) {
  const safeTake = clampPageSize(rawLimit, 100);
  const rows = await prisma.auditLog.findMany({
    where: { tenantId },
    take: safeTake,
    orderBy: { createdAt: "desc" },
  });
  const inflated = zlib.gunzipSync(gzBuf, { maxOutputLength: 4 * 1024 * 1024 });
  const thumb = await sharp(inflated, { limitInputPixels: 16_000_000, sequentialRead: true })
    .resize(256, 256, { fit: "cover" })
    .webp({ quality: 82 })
    .toBuffer();
  return { rows, thumbBytes: thumb.length };
}`;
}

export function auditDosCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?:^\s*|\s+)\/\/.*$/, ""))
    .join("\n");

  const findings = [];

  if (OVERSIZED_BODY_LIMIT_RE.test(active)) {
    findings.push({
      ruleId: "DO_OVERSIZED_JSON_BODY_PARSER_OOM",
      severity: "critical",
      title: "Global `express.json({ limit: '50mb'+' })` body parser allows 5–10 concurrent JSON requests to exhaust V8 heap RAM and OOM-kill containers!",
      remediation: "Cap default JSON parsers to `limit: '256kb'` (or `'1mb'`) and stream large uploads directly to object storage.",
    });
  }

  if (UNBOUNDED_PAGINATION_RE.test(active) && !active.includes("Math.min") && !active.includes("clampPageSize")) {
    findings.push({
      ruleId: "DO_UNBOUNDED_PAGINATION_TAKE_LIMIT_OOM",
      severity: "critical",
      title: "Unclamped `take: Number(req.query.limit)` pagination — `?limit=10000000` loads millions of ORM objects into memory (OWASP API4 DoS)!",
      remediation: "Clamp pagination via `Math.min(Math.max(1, parsed), 100)` on every list endpoint.",
    });
  }

  if (ZLIB_WITHOUT_MAX_OUTPUT_RE.test(active) && !active.includes("maxOutputLength")) {
    findings.push({
      ruleId: "DO_ZLIB_DECOMPRESSION_BOMB_NO_MAX_OUTPUT",
      severity: "high",
      title: "`zlib.gunzipSync` / `inflateSync` / `brotliDecompressSync` called without `maxOutputLength` — a 10 KB gzip bomb expands to 10 GB in RAM!",
      remediation: "Pass `{ maxOutputLength: 4 * 1024 * 1024 }` to every synchronous or streaming decompression call.",
    });
  }

  if (UNLIMITED_IMAGE_PIXELS_RE.test(active)) {
    findings.push({
      ruleId: "DO_IMAGE_DECOMPRESSION_PIXEL_FLOOD",
      severity: "high",
      title: "`sharp(..., { limitInputPixels: false })` or `Image.MAX_IMAGE_PIXELS = None` disables pixel-flood protection — tiny `65000x65000` PNGs allocate 16 GB RGBA buffers!",
      remediation: "Enforce `limitInputPixels: 16_000_000` (Sharp) or `Image.MAX_IMAGE_PIXELS = 16_000_000` (Pillow) before decoding.",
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
    hardenedDos: buildHardenedDosBlueprintBrowser(),
  };
}
