/**
 * SnapPress & Storefront Asset Studio — Client-Side Engine (Web App #13)
 * Pure geometry, JPEG/PNG EXIF segment scanner & tier gating (Node + Browser ES module).
 */

import { validateLicenseKeyFormat } from "./checkout.js";

export const FREE_SNAPPRESS_IMAGE_LIMIT = 5;
export const PRO_SNAPPRESS_IMAGE_LIMIT = 50;

export const SNAPPRESS_PRESETS = Object.freeze({
  whop_gumroad_1280x769: { width: 1280, height: 769, label: "Whop / Gumroad / Legiit (1280×769)" },
  payhip_itch_1280x800: { width: 1280, height: 800, label: "Payhip / itch.io Gallery (1280×800)" },
  youtube_1280x720: { width: 1280, height: 720, label: "YouTube / Product Hunt (1280×720)" },
  play_feature_1024x500: { width: 1024, height: 500, label: "Google Play Feature Graphic (1024×500)" },
  app_icon_512x512: { width: 512, height: 512, label: "Play Store / Square Icon (512×512)" },
  shorts_1080x1920: { width: 1080, height: 1920, label: "Shorts / Reels / TikTok (1080×1920)" },
});

/**
 * Deterministically compute foreground & crop coordinates for blurred-pad or center-crop framing.
 */
export function computeCoverLayout(srcWidth, srcHeight, presetKey = "whop_gumroad_1280x769", fitMode = "blur_pad") {
  const spec = SNAPPRESS_PRESETS[presetKey];
  if (!spec) {
    throw new Error(`Unknown SnapPress preset: ${presetKey}`);
  }
  const sw = Math.max(1, Number(srcWidth) || 1);
  const sh = Math.max(1, Number(srcHeight) || 1);
  const tw = spec.width;
  const th = spec.height;

  if (fitMode === "center_crop") {
    const scale = Math.max(tw / sw, th / sh);
    const cropW = Math.round(tw / scale);
    const cropH = Math.round(th / scale);
    const sx = Math.max(0, Math.floor((sw - cropW) / 2));
    const sy = Math.max(0, Math.floor((sh - cropH) / 2));
    return {
      mode: "center_crop",
      canvasWidth: tw,
      canvasHeight: th,
      sx,
      sy,
      sw: Math.min(sw, cropW),
      sh: Math.min(sh, cropH),
      dx: 0,
      dy: 0,
      dw: tw,
      dh: th,
    };
  }

  // blur_pad: fit inside 92% width x 90% height safe box centered over blurred backdrop
  const maxFgW = tw * 0.92;
  const maxFgH = th * 0.9;
  const fgScale = Math.min(maxFgW / sw, maxFgH / sh);
  const dw = Math.max(1, Math.round(sw * fgScale));
  const dh = Math.max(1, Math.round(sh * fgScale));
  const dx = Math.floor((tw - dw) / 2);
  const dy = Math.floor((th - dh) / 2);
  return {
    mode: "blur_pad",
    canvasWidth: tw,
    canvasHeight: th,
    sx: 0,
    sy: 0,
    sw,
    sh,
    dx,
    dy,
    dw,
    dh,
  };
}

/**
 * Scan raw JPEG or PNG bytes for APP1 EXIF/XMP or PNG eXIf/tEXt metadata chunks before stripping.
 * @param {Uint8Array} bytes
 */
export function scanImageMetadataSegments(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 12) {
    return { format: "unknown", metadataSegments: 0, labels: [] };
  }

  const labels = [];
  // JPEG SOI 0xFFD8
  if (bytes[0] === 0xff && bytes[1] === 0xd8) {
    let offset = 2;
    while (offset + 4 <= bytes.length && bytes[offset] === 0xff) {
      const marker = bytes[offset + 1];
      if (marker === 0xda || marker === 0xd9) break; // SOS or EOI
      const segLen = (bytes[offset + 2] << 8) | bytes[offset + 3];
      if (segLen < 2 || offset + 2 + segLen > bytes.length) break;
      if (marker === 0xe1) {
        const headerAscii = String.fromCharCode(...bytes.subarray(offset + 4, Math.min(offset + 10, bytes.length)));
        labels.push(headerAscii.startsWith("Exif") ? "JPEG_APP1_EXIF" : "JPEG_APP1_XMP");
      } else if (marker === 0xfe) {
        labels.push("JPEG_COMMENT");
      }
      offset += 2 + segLen;
    }
    return { format: "jpeg", metadataSegments: labels.length, labels };
  }

  // PNG signature 89 50 4E 47 0D 0A 1A 0A
  if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
    let offset = 8;
    while (offset + 8 <= bytes.length) {
      const len =
        ((bytes[offset] << 24) >>> 0) +
        (bytes[offset + 1] << 16) +
        (bytes[offset + 2] << 8) +
        bytes[offset + 3];
      const type = String.fromCharCode(
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7]
      );
      if (type === "eXIf" || type === "tEXt" || type === "iTXt" || type === "zTXt") {
        labels.push(`PNG_${type}`);
      }
      if (type === "IEND") break;
      offset += 12 + len;
    }
    return { format: "png", metadataSegments: labels.length, labels };
  }

  return { format: "other", metadataSegments: 0, labels: [] };
}

export function checkSnapPressTier(licenseKey = "") {
  const upper = String(licenseKey || "").trim().toUpperCase();
  const isPro =
    validateLicenseKeyFormat(upper) &&
    (upper.startsWith("FS-PRO-SP-") || upper.startsWith("FS-PRO-BUNDLE-"));
  return {
    isPro,
    maxImages: isPro ? PRO_SNAPPRESS_IMAGE_LIMIT : FREE_SNAPPRESS_IMAGE_LIMIT,
    allowMultiPreset: isPro,
    allowBadgeOverlay: isPro,
  };
}
