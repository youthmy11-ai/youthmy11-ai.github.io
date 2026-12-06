import { validateLicenseKeyFormat } from "./checkout.js";

const PLACEHOLDER_REGEX =
  /(\{\{[^{}\s]+\}\}|\{[^{}\s]+\}|%\{[^{}\s]+\}|\$\{[^{}\s]+\}|%(?:\d+\$)?[-+#0 ]*\d*(?:\.\d+)?[sdifuxX]|(?<!\w)\$[1-9]\d*(?!\w)|<\/?[0-9a-zA-Z_-]+>)/g;

export function isLocaleSyncPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-LS-") || upper.startsWith("FS-PRO-BUNDLE-");
}

export function extractLocalePlaceholders(text) {
  if (!text) return [];
  const matches = String(text).match(PLACEHOLDER_REGEX);
  return matches ? [...matches].sort() : [];
}

function flattenLocaleObject(obj, prefix = "", out = {}, isChromeMv3 = false) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return out;
  if (isChromeMv3 && !prefix) {
    for (const [k, v] of Object.entries(obj)) {
      if (v && typeof v === "object" && "message" in v) {
        out[k] = String(v.message ?? "");
      } else if (typeof v === "string" || typeof v === "number") {
        out[k] = String(v);
      }
    }
    return out;
  }
  for (const [k, v] of Object.entries(obj)) {
    if (k.startsWith("@")) continue; // Flutter ARB metadata
    const nextKey = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === "object" && !Array.isArray(v)) {
      flattenLocaleObject(v, nextKey, out, false);
    } else if (Array.isArray(v)) {
      v.forEach((item, idx) => {
        if (item && typeof item === "object") {
          flattenLocaleObject(item, `${nextKey}[${idx}]`, out, false);
        } else {
          out[`${nextKey}[${idx}]`] = item == null ? "" : String(item);
        }
      });
    } else {
      out[nextKey] = v == null ? "" : String(v);
    }
  }
  return out;
}

function unquotePo(token) {
  if (token.length >= 2 && token.startsWith('"') && token.endsWith('"')) {
    return token
      .slice(1, -1)
      .replace(/\\"/g, '"')
      .replace(/\\n/g, "\n")
      .replace(/\\t/g, "\t")
      .replace(/\\\\/g, "\\");
  }
  return token;
}

function parsePoCatalog(rawText) {
  const out = {};
  let curId = null;
  let curStr = null;
  let mode = "";
  const flush = () => {
    if (curId !== null && curStr !== null) {
      const k = curId.join("");
      const v = curStr.join("");
      if (k) out[k] = v;
    }
    curId = null;
    curStr = null;
  };
  for (const rawLine of String(rawText).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    if (line.startsWith("msgid ")) {
      flush();
      mode = "id";
      curId = [unquotePo(line.slice(6).trim())];
      curStr = [];
    } else if (line.startsWith("msgstr ")) {
      mode = "str";
      if (!curStr) curStr = [];
      curStr.push(unquotePo(line.slice(7).trim()));
    } else if (line.startsWith('"') && line.endsWith('"')) {
      const piece = unquotePo(line);
      if (mode === "id" && curId) curId.push(piece);
      else if (mode === "str" && curStr) curStr.push(piece);
    }
  }
  flush();
  return out;
}

export function parseLocaleCatalogBrowser(rawInput) {
  if (rawInput && typeof rawInput === "object" && !Array.isArray(rawInput)) {
    const vals = Object.values(rawInput).slice(0, 8);
    const isMv3 = vals.length > 0 && vals.every((v) => v && typeof v === "object" && "message" in v);
    const isArb = "@@locale" in rawInput || Object.keys(rawInput).some((k) => k.startsWith("@"));
    return {
      map: flattenLocaleObject(rawInput, "", {}, isMv3),
      format: isMv3 ? "chrome-mv3" : isArb ? "flutter-arb" : "nested-json",
    };
  }
  const stripped = String(rawInput ?? "").replace(/^\uFEFF/, "").trim();
  if (stripped.startsWith("msgid ") || stripped.includes("\nmsgid ")) {
    return { map: parsePoCatalog(stripped), format: "gettext-po" };
  }
  const parsed = JSON.parse(stripped);
  return parseLocaleCatalogBrowser(parsed);
}

function looksTranslatable(src) {
  const s = String(src || "").trim();
  if (s.length < 4) return false;
  const noPh = s.replace(PLACEHOLDER_REGEX, "").trim();
  if (noPh.length < 4 || /^https?:\/\/\S+$/.test(noPh)) return false;
  return /[A-Za-z]{3,}/.test(noPh);
}

function unflattenNested(flatMap) {
  const root = {};
  for (const [dotted, val] of Object.entries(flatMap)) {
    const parts = dotted.split(".");
    let cur = root;
    for (let i = 0; i < parts.length - 1; i += 1) {
      const p = parts[i];
      if (!cur[p] || typeof cur[p] !== "object") cur[p] = {};
      cur = cur[p];
    }
    cur[parts[parts.length - 1]] = val;
  }
  return root;
}

function escapeCsvCell(val) {
  let str = String(val ?? "");
  if (/^[=+\-@]/.test(str)) str = `'${str}`;
  if (/[",\r\n]/.test(str)) return `"${str.replace(/"/g, '""')}"`;
  return str;
}

export function auditLocalePairBrowser(sourceInput, targetInput, opts = {}) {
  const { map: srcMap, format } = parseLocaleCatalogBrowser(sourceInput);
  const { map: tgtMap } = parseLocaleCatalogBrowser(targetInput);
  const overflowRatio = opts.overflowRatio || 1.65;

  const missingKeys = [];
  const emptyKeys = [];
  const brokenPlaceholderKeys = [];
  const untranslatedKeys = [];
  const overflowKeys = [];
  const orphanKeys = [];
  const issues = [];
  const syncedFlat = {};

  for (const [key, srcVal] of Object.entries(srcMap)) {
    if (!(key in tgtMap)) {
      missingKeys.push(key);
      syncedFlat[key] = `[TODO] ${srcVal}`;
      issues.push({ severity: "HIGH", category: "MISSING_KEY", key, detail: "Missing from target catalog." });
      continue;
    }
    const tgtVal = tgtMap[key];
    if (!tgtVal.trim() && srcVal.trim()) {
      emptyKeys.push(key);
      syncedFlat[key] = `[TODO] ${srcVal}`;
      issues.push({ severity: "HIGH", category: "EMPTY_VALUE", key, detail: "Target translation is empty." });
      continue;
    }
    syncedFlat[key] = tgtVal;

    const srcPh = extractLocalePlaceholders(srcVal);
    const tgtPh = extractLocalePlaceholders(tgtVal);
    if (srcPh.join("|") !== tgtPh.join("|")) {
      brokenPlaceholderKeys.push(key);
      issues.push({
        severity: "CRITICAL",
        category: "BROKEN_PLACEHOLDER",
        key,
        detail: `Expected [${srcPh.join(", ") || "none"}], found [${tgtPh.join(", ") || "none"}].`,
      });
    }
    if (tgtVal.trim() === srcVal.trim() && looksTranslatable(srcVal)) {
      untranslatedKeys.push(key);
      issues.push({ severity: "WARN", category: "UNTRANSLATED", key, detail: "Matches English source verbatim." });
    }
    const sLen = srcVal.trim().length;
    const tLen = tgtVal.trim().length;
    if (sLen >= 4 && tLen > Math.max(sLen + 8, Math.round(sLen * overflowRatio))) {
      overflowKeys.push(key);
      issues.push({
        severity: "WARN",
        category: "LENGTH_OVERFLOW",
        key,
        detail: `Expands ${sLen} -> ${tLen} chars (${(tLen / sLen).toFixed(2)}x), risking mobile button clipping.`,
      });
    }
  }

  for (const key of Object.keys(tgtMap)) {
    if (!(key in srcMap)) {
      orphanKeys.push(key);
      issues.push({ severity: "INFO", category: "ORPHAN_KEY", key, detail: "Stale key removed from base catalog." });
    }
  }

  const totalKeys = Object.keys(srcMap).length;
  const translatedKeys = Math.max(0, totalKeys - missingKeys.length - emptyKeys.length);
  const coveragePct = totalKeys > 0 ? Number(((translatedKeys / totalKeys) * 100).toFixed(1)) : 100;
  const penalty =
    brokenPlaceholderKeys.length * 18 +
    missingKeys.length * 8 +
    emptyKeys.length * 8 +
    untranslatedKeys.length * 3 +
    overflowKeys.length * 2 +
    orphanKeys.length;
  const healthScore = Math.max(0, Math.min(100, 100 - penalty));

  const csvRows = [
    ["key", "status", "source_text", "target_text", "required_placeholders", "max_recommended_chars"].join(","),
  ];
  for (const [key, srcVal] of Object.entries(srcMap)) {
    const tgtVal = tgtMap[key] ?? "";
    const status = brokenPlaceholderKeys.includes(key)
      ? "BROKEN_PLACEHOLDER"
      : missingKeys.includes(key)
      ? "MISSING"
      : emptyKeys.includes(key)
      ? "EMPTY"
      : untranslatedKeys.includes(key)
      ? "UNTRANSLATED"
      : "OK";
    const ph = extractLocalePlaceholders(srcVal).join(" ");
    const maxChars = Math.max(srcVal.length + 8, Math.round(srcVal.length * overflowRatio));
    csvRows.push([key, status, srcVal, tgtVal, ph, maxChars].map(escapeCsvCell).join(","));
  }

  const mdLines = [
    `# LocaleSync Audit — Score: ${healthScore}/100 · Coverage: ${coveragePct}% (${format})`,
    "",
    `- **Total Base Keys**: ${totalKeys} (${translatedKeys} translated, ${missingKeys.length} missing, ${emptyKeys.length} empty)`,
    `- **Critical Placeholder Mismatches**: ${brokenPlaceholderKeys.length}`,
    `- **Untranslated Fallbacks / UI Overflows / Stale Orphans**: ${untranslatedKeys.length} / ${overflowKeys.length} / ${orphanKeys.length}`,
    "",
    "## Actionable Findings",
    ...(issues.length
      ? issues.map((i) => `- **[${i.severity}] \`${i.key}\`** (${i.category}): ${i.detail}`)
      : ["- Zero localization defects detected."]),
  ];

  return {
    format,
    totalKeys,
    translatedKeys,
    coveragePct,
    healthScore,
    missingKeys,
    emptyKeys,
    brokenPlaceholderKeys,
    untranslatedKeys,
    overflowKeys,
    orphanKeys,
    issues,
    syncedJson: JSON.stringify(unflattenNested(syncedFlat), null, 2),
    translatorCsv: csvRows.join("\n") + "\n",
    markdownReport: mdLines.join("\n"),
  };
}
