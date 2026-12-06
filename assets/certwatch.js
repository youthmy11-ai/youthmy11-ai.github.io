import { validateLicenseKeyFormat } from "./checkout.js";

export function isCertWatchPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-CW-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const OID_MAP = {
  "2.5.4.3": "CN",
  "2.5.4.10": "O",
  "1.2.840.113549.1.1.1": "RSA",
  "1.2.840.10045.2.1": "ECDSA",
  "1.3.101.112": "Ed25519",
  "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
  "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
  "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
  "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
  "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
};

function decodeBase64Bytes(b64) {
  const clean = b64.replace(/\s+/g, "");
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(clean, "base64"));
  }
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function readDerTlv(buf, offset = 0) {
  const tag = buf[offset++];
  let len = buf[offset++];
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | buf[offset++];
  }
  return { tag, val: buf.subarray(offset, offset + len), next: offset + len };
}

function iterDerChildren(buf) {
  const out = [];
  let pos = 0;
  while (pos < buf.length) {
    const tlv = readDerTlv(buf, pos);
    out.push(tlv);
    pos = tlv.next;
  }
  return out;
}

function decodeOid(val) {
  if (!val.length) return "";
  const parts = [Math.floor(val[0] / 40), val[0] % 40];
  let acc = 0;
  for (let i = 1; i < val.length; i++) {
    acc = (acc * 128) + (val[i] & 0x7f);
    if (!(val[i] & 0x80)) {
      parts.push(acc);
      acc = 0;
    }
  }
  return parts.join(".");
}

function decodeAsn1Time(tag, val) {
  const s = new TextDecoder().decode(val).trim();
  if (tag === 0x17) {
    const yy = Number(s.slice(0, 2));
    const yr = yy < 50 ? 2000 + yy : 1900 + yy;
    return new Date(`${yr}-${s.slice(2, 4)}-${s.slice(4, 6)}T${s.slice(6, 8)}:${s.slice(8, 10)}:${s.slice(10, 12)}Z`);
  }
  return new Date(`${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}T${s.slice(8, 10)}:${s.slice(10, 12)}:${s.slice(12, 14)}Z`);
}

function decodeDn(seqBytes) {
  const dec = new TextDecoder();
  const attrs = {};
  for (const s of iterDerChildren(seqBytes)) {
    if (s.tag !== 0x31) continue;
    for (const atv of iterDerChildren(s.val)) {
      const p = iterDerChildren(atv.val);
      if (p.length >= 2 && p[0].tag === 0x06) {
        const oid = decodeOid(p[0].val);
        attrs[OID_MAP[oid] || oid] = dec.decode(p[1].val);
      }
    }
  }
  return attrs;
}

export function matchesRfc6125Hostname(pattern, hostname) {
  const pat = String(pattern || "").trim().toLowerCase().replace(/\.$/, "");
  const host = String(hostname || "").trim().toLowerCase().replace(/\.$/, "");
  if (!pat || !host) return false;
  if (!pat.includes("*")) return pat === host;
  if (!pat.startsWith("*.") || pat.indexOf("*", 1) !== -1) return false;
  const suffix = pat.slice(2);
  if (!suffix.includes(".") || !host.endsWith("." + suffix)) return false;
  const left = host.slice(0, host.length - suffix.length - 1);
  return left.length > 0 && !left.includes(".");
}

function parsePemDerCert(b64) {
  const der = decodeBase64Bytes(b64);
  const top = iterDerChildren(readDerTlv(der, 0).val);
  const tbs = iterDerChildren(top[0].val);
  const sigSeq = iterDerChildren(top[1].val);
  const sigOid = sigSeq.length ? decodeOid(sigSeq[0].val) : "";
  let idx = tbs[0].tag === 0xa0 ? 1 : 0;
  idx += 2; // serial + inner sig
  const issuerAttrs = decodeDn(tbs[idx++].val);
  const valItems = iterDerChildren(tbs[idx++].val);
  const notBefore = decodeAsn1Time(valItems[0].tag, valItems[0].val);
  const notAfter = decodeAsn1Time(valItems[1].tag, valItems[1].val);
  const subjectAttrs = decodeDn(tbs[idx++].val);
  const spki = iterDerChildren(tbs[idx++].val);
  const pkAlg = iterDerChildren(spki[0].val);
  const keyType = OID_MAP[decodeOid(pkAlg[0].val)] || "RSA";
  let keyBits = 2048;
  if (keyType === "RSA" && spki[1]?.tag === 0x03) {
    const rsaParts = iterDerChildren(readDerTlv(spki[1].val.subarray(1), 0).val);
    if (rsaParts[0]?.tag === 0x02) {
      let mod = rsaParts[0].val;
      while (mod.length && mod[0] === 0) mod = mod.subarray(1);
      keyBits = mod.length * 8;
    }
  }
  const sans = [];
  let isCa = false;
  const dec = new TextDecoder();
  while (idx < tbs.length) {
    if (tbs[idx].tag === 0xa3) {
      for (const ext of iterDerChildren(readDerTlv(tbs[idx].val, 0).val)) {
        const ef = iterDerChildren(ext.val);
        const eOid = decodeOid(ef[0].val);
        const oct = ef[ef.length - 1].val;
        if (eOid === "2.5.29.17") {
          for (const gn of iterDerChildren(readDerTlv(oct, 0).val)) {
            if (gn.tag === 0x82) sans.push(dec.decode(gn.val).trim());
          }
        } else if (eOid === "2.5.29.19") {
          for (const bc of iterDerChildren(readDerTlv(oct, 0).val)) {
            if (bc.tag === 0x01 && bc.val[0] !== 0) isCa = true;
          }
        }
      }
    }
    idx++;
  }
  const subjectStr = Object.entries(subjectAttrs).map(([k, v]) => `${k}=${v}`).join(", ");
  const issuerStr = Object.entries(issuerAttrs).map(([k, v]) => `${k}=${v}`).join(", ");
  return {
    subject: subjectStr,
    subjectCn: subjectAttrs.CN || "",
    issuer: issuerStr,
    issuerCn: issuerAttrs.CN || "",
    selfSigned: subjectStr === issuerStr,
    isCa,
    notBefore: notBefore.toISOString(),
    notAfter: notAfter.toISOString(),
    signatureAlgorithm: OID_MAP[sigOid] || sigOid,
    keyType,
    keyBits,
    sans,
  };
}

export function auditCertificateChainBrowser(rawInput, targetHostname = "", evalNowIso = null) {
  const text = String(rawInput || "");
  const now = evalNowIso ? new Date(evalNowIso) : new Date();
  const findings = [];

  if (/-----BEGIN (?:RSA |EC |ENCRYPTED |OPENSSH )?PRIVATE KEY-----/.test(text)) {
    findings.push({
      severity: "CRITICAL",
      code: "CERT_PRIVATE_KEY_LEAKED_IN_CHAIN",
      detail: "Private key block detected inside certificate bundle!",
    });
  }

  const pemMatches = [...text.matchAll(/-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----/g)];
  let certs = [];
  if (pemMatches.length) {
    certs = pemMatches.map((m) => parsePemDerCert(m[1]));
  } else {
    const parsed = JSON.parse(text.trim());
    const arr = Array.isArray(parsed) ? parsed : parsed.certificates || [parsed];
    certs = arr.map((c) => ({
      subject: c.subject || `CN=${c.subject_cn || "example.com"}`,
      subjectCn: c.subject_cn || "example.com",
      issuer: c.issuer || `CN=${c.issuer_cn || "R11"}`,
      issuerCn: c.issuer_cn || "R11",
      selfSigned: Boolean(c.self_signed ?? c.subject === c.issuer),
      isCa: Boolean(c.is_ca),
      notBefore: c.not_before || "2026-10-01T00:00:00Z",
      notAfter: c.not_after || "2026-12-31T00:00:00Z",
      signatureAlgorithm: c.signature_algorithm || "sha256WithRSAEncryption",
      keyType: c.key_type || "RSA",
      keyBits: Number(c.key_bits || 2048),
      sans: Array.isArray(c.sans) ? c.sans : [],
    }));
  }

  const leaf = certs[0];
  const nb = new Date(leaf.notBefore);
  const na = new Date(leaf.notAfter);
  const daysRemaining = Math.round(((na.getTime() - now.getTime()) / 86400000) * 10) / 10;
  const validityDays = Math.round(((na.getTime() - nb.getTime()) / 86400000) * 10) / 10;

  if (daysRemaining < 0) {
    findings.push({ severity: "CRITICAL", code: "CERT_EXPIRED", detail: `Leaf certificate expired ${Math.abs(daysRemaining)}d ago!` });
  } else if (daysRemaining <= 14) {
    findings.push({ severity: "HIGH", code: "CERT_EXPIRING_IMMINENT", detail: `Expires in ${daysRemaining}d (<= 14d renewal gate).` });
  }
  if (validityDays > 398) {
    findings.push({ severity: "HIGH", code: "CERT_APPLE_CHROME_MAX_LIFETIME_EXCEEDED", detail: `Validity ${validityDays}d exceeds 398d browser limit.` });
  }
  if (/sha1|md5/i.test(leaf.signatureAlgorithm)) {
    findings.push({ severity: "CRITICAL", code: "CERT_DEPRECATED_HASH_SIGNATURE", detail: `Weak signature '${leaf.signatureAlgorithm}'.` });
  }
  if (leaf.keyType === "RSA" && leaf.keyBits < 2048) {
    findings.push({ severity: "CRITICAL", code: "CERT_WEAK_RSA_KEY_SIZE", detail: `RSA key is ${leaf.keyBits} bits (< 2048 min).` });
  }
  if (certs.length === 1 && !leaf.selfSigned && !leaf.isCa) {
    findings.push({ severity: "HIGH", code: "CERT_MISSING_INTERMEDIATE_CHAIN", detail: "Missing intermediate CA in fullchain.pem (breaks curl/Node/Python/webhooks)." });
  }
  const hostClean = String(targetHostname || "").trim().toLowerCase().replace(/\.$/, "");
  if (hostClean && !leaf.sans.some((s) => matchesRfc6125Hostname(s, hostClean))) {
    findings.push({ severity: "CRITICAL", code: "CERT_SAN_HOSTNAME_MISMATCH", detail: `Host '${hostClean}' does not match RFC 6125 SANs (${leaf.sans.join(", ") || "none"}).` });
  }

  const penalty = findings.reduce((acc, f) => acc + (f.severity === "CRITICAL" ? 35 : f.severity === "HIGH" ? 20 : 10), 0);
  const securityScore = Math.max(0, 100 - penalty);
  const grade = securityScore >= 96 ? "A+" : securityScore >= 88 ? "A" : securityScore >= 75 ? "B" : securityScore >= 60 ? "C" : securityScore >= 40 ? "D" : "F";
  const apex = (hostClean || (leaf.sans[0] || "example.com").replace(/^\*\./, "")).split(".").slice(-2).join(".");
  const caaDnsConfig = `${apex}. 3600 IN CAA 0 issue "letsencrypt.org"\n${apex}. 3600 IN CAA 0 issuewild "letsencrypt.org"\n${apex}. 3600 IN CAA 0 iodef "mailto:secops@${apex}"`;
  const markdownReport = [
    `# CertWatch X.509 Chain Audit — Grade ${grade} (${securityScore}/100)`,
    `- Chain Length: ${certs.length} · Days Remaining: ${daysRemaining}d · Key: ${leaf.keyType}-${leaf.keyBits}`,
    ...findings.map((f) => `- [${f.severity}] ${f.code}: ${f.detail}`),
  ].join("\n");

  return { securityScore, grade, daysRemaining, chainLength: certs.length, findings, caaDnsConfig, markdownReport };
}
