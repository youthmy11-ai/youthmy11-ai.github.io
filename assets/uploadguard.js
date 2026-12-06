import { validateLicenseKeyFormat } from "./checkout.js";

export function isUploadGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-UP-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const UPLOAD_HANDLER_RE = /(?:\bmulter\s*\(|UploadFile|Formidable|busboy|PutObjectCommand)/i;
const CLIENT_FILENAME_PATH_RE = /(?:path\.(?:join|resolve)\s*\([^)]*(?:originalname|filename)|writeFileSync\s*\([^)]*(?:originalname|filename))/i;
const MIME_ONLY_CHECK_RE = /(?:file\.mimetype|content_type)\.(?:startsWith|includes)\s*\(\s*['"]image\//i;
const MAGIC_BYTE_CHECK_RE = /(?:fileTypeFromBuffer|magic\.from_buffer|detectFileType)/i;
const SVG_OR_INLINE_XSS_RE = /(?:image\/svg\+xml|\.svg\b|text\/html)/i;
const ATTACHMENT_DISPOSITION_RE = /Content-?Disposition\s*['"]?\s*[:=]\s*['"]attachment/i;
const FILE_SIZE_LIMIT_RE = /(?:fileSize\s*:|content-length-range|MAX_UPLOAD_BYTES)/i;
const ZIP_SLIP_RE = /\.(?:extractall|extractAllTo)\s*\(/i;

export function buildHardenedUploadBlueprintBrowser() {
  return `// Hardened Upload Handler (5MB Cap + Magic-Byte Sniffing + UUID Key + Isolated S3 Attachment)
import multer from "multer";
import crypto from "node:crypto";
import { fileTypeFromBuffer } from "file-type";

const ALLOWED_MAGIC = new Map([["image/png", "png"], ["image/jpeg", "jpg"], ["image/webp", "webp"]]);
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 5 * 1024 * 1024, files: 1 } });

app.post("/api/upload", upload.single("file"), async (req, res) => {
  const sig = await fileTypeFromBuffer(req.file.buffer);
  const ext = sig ? ALLOWED_MAGIC.get(sig.mime) : undefined;
  if (!ext) return res.status(415).json({ error: "Unsupported binary signature" });
  const objectKey = \`quarantine/\${crypto.randomUUID()}.\${ext}\`;
  await s3.send(new PutObjectCommand({
    Bucket: "acme-user-uploads-sandbox",
    Key: objectKey,
    Body: req.file.buffer,
    ContentType: sig.mime,
    ContentDisposition: "attachment",
  }));
  res.json({ key: objectKey });
});`;
}

export function auditUploadCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .map((ln) => ln.replace(/(?<!:)\/\/.*$/, ""))
    .join("\n");

  const findings = [];
  const hasUpload = UPLOAD_HANDLER_RE.test(active);

  if (CLIENT_FILENAME_PATH_RE.test(active)) {
    findings.push({
      ruleId: "UP_CLIENT_FILENAME_PATH_TRAVERSAL",
      severity: "critical",
      title: "Client-controlled `originalname` / `filename` joined directly into filesystem path — `../../` Path Traversal & webroot shell overwrite!",
      remediation: "Discard client filenames completely and generate server-side `crypto.randomUUID()` keys.",
    });
  }

  if (MIME_ONLY_CHECK_RE.test(active) && !MAGIC_BYTE_CHECK_RE.test(active)) {
    findings.push({
      ruleId: "UP_MIME_HEADER_TRUST_WITHOUT_MAGIC_BYTES",
      severity: "critical",
      title: "Upload filter trusts spoofable `file.mimetype.startsWith('image/')` HTTP header without binary magic-byte inspection!",
      remediation: "Verify magic bytes via `fileTypeFromBuffer()` against an explicit `png/jpg/webp` allowlist and re-encode images.",
    });
  }

  if (SVG_OR_INLINE_XSS_RE.test(active) || (hasUpload && !ATTACHMENT_DISPOSITION_RE.test(active))) {
    findings.push({
      ruleId: "UP_SVG_HTML_INLINE_STORED_XSS",
      severity: "critical",
      title: "User uploads served inline or permitting `image/svg+xml` without `Content-Disposition: attachment` — Stored XSS on app/CDN origin!",
      remediation: "Block `.svg`/`.html` uploads, serve from a cookieless sandbox domain, and set `ContentDisposition: 'attachment'`.",
    });
  }

  if (hasUpload && !FILE_SIZE_LIMIT_RE.test(active)) {
    findings.push({
      ruleId: "UP_MISSING_FILE_SIZE_CEILING_OOM",
      severity: "high",
      title: "Multipart upload parser omits explicit `limits: { fileSize }` / `content-length-range` ceiling — trivial RAM/disk exhaustion DoS!",
      remediation: "Enforce strict `limits: { fileSize: 5 * 1024 * 1024, files: 1 }` before buffering uploads.",
    });
  }

  if (ZIP_SLIP_RE.test(active)) {
    findings.push({
      ruleId: "UP_ZIP_EXTRACTALL_SLIP_TRAVERSAL",
      severity: "high",
      title: "Archive `extractall()` invoked without canonical destination path containment — vulnerable to `Zip-Slip` arbitrary file overwrite!",
      remediation: "Validate every member's resolved realpath starts with the target extraction root and reject symlinks.",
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
    hardenedUpload: buildHardenedUploadBlueprintBrowser(),
  };
}
