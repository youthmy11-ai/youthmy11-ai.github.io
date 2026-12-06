/**
 * QrCampaign & UTM Link Card Studio — Client-Side Engine (Web App #17)
 * Uses pure-JS offline assets/qr.js + UTM PII Hygiene Auditor + Wi-Fi/vCard Builders
 */

import { renderQrSvg } from "./qr.js";
import { validateLicenseKeyFormat } from "./checkout.js";

const PII_KEY_RE = /(email|e-mail|phone|tel|passwd|password|token|secret|ssn)/i;
const EMAIL_VALUE_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;

export function buildAndAuditUtmLink(
  baseUrl,
  { utmSource = "", utmMedium = "", utmCampaign = "", utmContent = "", utmTerm = "" } = {}
) {
  let parsed;
  try {
    parsed = new URL(String(baseUrl || "").trim());
  } catch {
    throw new Error("Destination URL must start with https:// or http:// and contain a valid domain.");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Destination URL must use https:// or http://.");
  }

  const warnings = [];
  let piiStripped = 0;
  const cleanParams = new URLSearchParams();
  for (const [k, v] of parsed.searchParams.entries()) {
    if (PII_KEY_RE.test(k) || EMAIL_VALUE_RE.test(v)) {
      piiStripped += 1;
      warnings.push(`Stripped PII query parameter '${k}' (Analytics privacy violation).`);
      continue;
    }
    if (!k.toLowerCase().startsWith("utm_")) {
      cleanParams.append(k, v);
    }
  }

  function normSlug(val, label) {
    const raw = String(val || "").trim();
    if (!raw) return "";
    const norm = raw.toLowerCase().replace(/\s+/g, "_");
    if (norm !== raw) {
      warnings.push(`Normalized '${label}' to lowercase snake_case ('${norm}').`);
    }
    return norm;
  }

  const src = normSlug(utmSource, "utm_source");
  const med = normSlug(utmMedium, "utm_medium");
  const cmp = normSlug(utmCampaign, "utm_campaign");
  const cnt = normSlug(utmContent, "utm_content");
  const trm = normSlug(utmTerm, "utm_term");

  if (!src || !med || !cmp) {
    warnings.push("Recommended: include utm_source, utm_medium, and utm_campaign together.");
  }

  if (src) cleanParams.set("utm_source", src);
  if (med) cleanParams.set("utm_medium", med);
  if (cmp) cleanParams.set("utm_campaign", cmp);
  if (cnt) cleanParams.set("utm_content", cnt);
  if (trm) cleanParams.set("utm_term", trm);

  parsed.search = cleanParams.toString();
  const finalUrl = parsed.toString();
  return {
    finalUrl,
    piiStripped,
    warnings,
    qrSvg: renderQrSvg(finalUrl, { darkColor: "#0f172a", lightColor: "#ffffff", margin: 4 }),
  };
}

export function buildWifiQrPayload(ssid, password = "", security = "WPA", hidden = false) {
  const sec = !password ? "nopass" : String(security || "WPA").toUpperCase();
  const esc = (s) => String(s || "").replace(/\\/g, "\\\\").replace(/;/g, "\\;").replace(/,/g, "\\,").replace(/:/g, "\\:");
  return `WIFI:T:${sec};S:${esc(ssid).trim()};P:${esc(password)};H:${hidden ? "true" : "false"};;`;
}

export function buildVcardQrPayload({ fullName, org = "", email = "", phone = "", website = "" }) {
  const lines = ["BEGIN:VCARD", "VERSION:3.0", `FN:${String(fullName || "").trim()}`];
  if (org) lines.push(`ORG:${String(org).trim()}`);
  if (email) lines.push(`EMAIL:${String(email).trim()}`);
  if (phone) lines.push(`TEL:${String(phone).trim()}`);
  if (website) lines.push(`URL:${String(website).trim()}`);
  lines.push("END:VCARD");
  return lines.join("\n");
}

export function isQrCampaignPro(licenseKey = "") {
  const upper = String(licenseKey || "").trim().toUpperCase();
  return (
    validateLicenseKeyFormat(upper) &&
    (upper.startsWith("FS-PRO-QC-") || upper.startsWith("FS-PRO-BUNDLE-"))
  );
}
