import { validateLicenseKeyFormat } from "./checkout.js";

const ESP_INCLUDE_LOOKUPS = {
  "_spf.google.com": 3,
  "spf.protection.outlook.com": 2,
  "sendgrid.net": 1,
  "servers.mcsv.net": 2,
  "_spf.hubspot.com": 3,
  "amazonses.com": 1,
  "mailgun.org": 2,
  "spf.mtasv.net": 1,
  "spf.klaviyo.com": 2,
  "spf.brevo.com": 1,
};

export function isDnsGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-DG-") || upper.startsWith("FS-PRO-BUNDLE-");
}

function estimateDkimRsaBits(pB64) {
  const cleaned = String(pB64 || "").replace(/\s+/g, "");
  if (!cleaned) return 0;
  try {
    const pad = "=".repeat((4 - (cleaned.length % 4)) % 4);
    const bin = atob(cleaned + pad);
    const len = bin.length;
    if (len >= 520) return 4096;
    if (len >= 270) return 2048;
    if (len >= 140) return 1024;
    return Math.max(512, len * 8);
  } catch {
    return 0;
  }
}

export function buildHardenedDnsZoneBrowser(domain, espIncludes = null, dmarcRuaEmail = "", bimiSvgUrl = "") {
  const dom = String(domain || "example.com").trim().toLowerCase().replace(/\.+$/, "") || "example.com";
  const includes = Array.isArray(espIncludes) && espIncludes.length ? espIncludes : ["_spf.google.com", "sendgrid.net"];
  const incStr = includes.filter(Boolean).map((x) => `include:${x}`).join(" ");
  const spfVal = `v=spf1 ${incStr} -all`.replace(/\s+/g, " ").trim();
  const rua = dmarcRuaEmail || `dmarc-reports@${dom}`;

  const lines = [
    `; Hardened RFC 7208 / 6376 / 7489 / 8461 BIND / Cloudflare Zone for ${dom}`,
    `${dom}. 3600 IN TXT "${spfVal}"`,
    `_dmarc.${dom}. 3600 IN TXT "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; pct=100; rua=mailto:${rua}"`,
    `_mta-sts.${dom}. 3600 IN TXT "v=STSv1; id=2026120601"`,
    `_smtp._tls.${dom}. 3600 IN TXT "v=TLSRPTv1; rua=mailto:${rua}"`,
  ];
  if (String(bimiSvgUrl || "").trim()) {
    lines.push(`default._bimi.${dom}. 3600 IN TXT "v=BIMI1; l=${String(bimiSvgUrl).trim()}"`);
  }
  return `${lines.join("\n")}\n`;
}

export function auditDomainRecordsBrowser(domain, rawRecordsText) {
  const dom = String(domain || "example.com").trim().toLowerCase().replace(/\.+$/, "") || "example.com";
  const lines = String(rawRecordsText || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith(";"));

  const findings = [];
  const spfRecords = [];
  const dmarcRecords = [];
  const dkimRecords = [];
  let hasMtaSts = false;
  let hasBimi = false;

  for (const ln of lines) {
    const unquoted = ln.replace(/"\s+"/g, "").replace(/"/g, "");
    const mSpf = unquoted.match(/(v=spf1\b[^\r\n]*)/i);
    if (mSpf) spfRecords.push(mSpf[1].trim());
    const mDmarc = unquoted.match(/(v=DMARC1\s*;[^\r\n]*)/i);
    if (mDmarc) dmarcRecords.push(mDmarc[1].trim());
    const mDkim = unquoted.match(/(v=DKIM1\s*;[^\r\n]*)/i);
    if (mDkim) dkimRecords.push(mDkim[1].trim());
    if (/v=STSv1/i.test(unquoted)) hasMtaSts = true;
    if (/v=BIMI1/i.test(unquoted)) hasBimi = true;
  }

  let spfLookupsEstimated = 0;
  const espDetected = [];
  if (!spfRecords.length) {
    findings.push({
      severity: "CRITICAL",
      code: "SPF_MISSING",
      detail: "No v=spf1 TXT record found — envelope MailFrom spoofing is unprotected.",
      remediation: "Publish one apex v=spf1 TXT record ending with '-all'.",
    });
  } else {
    if (spfRecords.length > 1) {
      findings.push({
        severity: "CRITICAL",
        code: "SPF_MULTIPLE_RECORDS_PERMERROR",
        detail: `Found ${spfRecords.length} v=spf1 TXT records — triggers instant RFC 7208 PermError!`,
        remediation: "Consolidate all senders into a single v=spf1 TXT record.",
      });
    }
    const spf = spfRecords[0];
    for (const tok of spf.split(/\s+/).slice(1)) {
      const tLow = tok.replace(/^[+\-~?]/, "").toLowerCase();
      if (tLow.startsWith("include:")) {
        const incDom = tLow.slice(8);
        espDetected.push(incDom);
        spfLookupsEstimated += ESP_INCLUDE_LOOKUPS[incDom] ?? 1;
      } else if (
        tLow === "a" ||
        tLow === "mx" ||
        tLow.startsWith("a:") ||
        tLow.startsWith("a/") ||
        tLow.startsWith("mx:") ||
        tLow.startsWith("mx/") ||
        tLow.startsWith("exists:") ||
        tLow.startsWith("redirect=")
      ) {
        spfLookupsEstimated += 1;
      } else if (tLow === "ptr" || tLow.startsWith("ptr:")) {
        spfLookupsEstimated += 1;
        findings.push({
          severity: "HIGH",
          code: "SPF_DEPRECATED_PTR_MECHANISM",
          detail: "SPF uses deprecated 'ptr' mechanism (RFC 7208 §5.5).",
          remediation: "Replace 'ptr' with explicit 'ip4:'/'ip6:' or 'include:' entries.",
        });
      }
    }

    if (spfLookupsEstimated > 10) {
      findings.push({
        severity: "CRITICAL",
        code: "SPF_EXCEEDS_10_DNS_LOOKUP_LIMIT",
        detail: `Estimated ${spfLookupsEstimated} DNS lookups (>10 RFC 7208 hard limit) — causes Gmail/Yahoo SPF PermError!`,
        remediation: "Split marketing/transactional ESPs onto subdomains (e.g. mail.yourdomain.com).",
      });
    }
    if (/\+all\b|\?all\b/i.test(spf)) {
      findings.push({
        severity: "CRITICAL",
        code: "SPF_OPEN_SPOOFING_ALL",
        detail: "SPF ends with '+all' or '?all', allowing any IP on the internet to spoof your domain!",
        remediation: "Use strict '-all' (HardFail).",
      });
    } else if (/~all\b/i.test(spf)) {
      findings.push({
        severity: "WARN",
        code: "SPF_SOFTFAIL_ALL",
        detail: "SPF ends with '~all' (SoftFail) rather than '-all' (HardFail).",
        remediation: "Tighten to '-all' once all sending ESPs are verified.",
      });
    }
  }

  let dmarcPolicy = "missing";
  if (!dmarcRecords.length) {
    findings.push({
      severity: "CRITICAL",
      code: "DMARC_MISSING",
      detail: "No _dmarc TXT record found — fails Google/Yahoo bulk-sender authentication requirements.",
      remediation: "Publish _dmarc TXT with 'v=DMARC1; p=quarantine;' or 'p=reject;'.",
    });
  } else {
    const dm = dmarcRecords[0];
    const mPol = dm.match(/\bp\s*=\s*([a-zA-Z]+)/);
    dmarcPolicy = mPol ? mPol[1].toLowerCase() : "invalid";
    if (dmarcPolicy === "none") {
      findings.push({
        severity: "HIGH",
        code: "DMARC_POLICY_NONE_NO_ENFORCEMENT",
        detail: "DMARC policy 'p=none' monitors without blocking spoofed emails.",
        remediation: "Enforce 'p=quarantine' or 'p=reject' once RUA reports are clean.",
      });
    }
    if (!/\brua\s*=/i.test(dm)) {
      findings.push({
        severity: "WARN",
        code: "DMARC_MISSING_RUA_REPORTS",
        detail: "DMARC omits 'rua=mailto:...' aggregate XML reporting.",
        remediation: "Add rua=mailto:dmarc-reports@yourdomain.com.",
      });
    }
  }

  let dkimBitsEstimated = 0;
  if (!dkimRecords.length) {
    findings.push({
      severity: "HIGH",
      code: "DKIM_RECORD_NOT_PROVIDED",
      detail: "No selector._domainkey v=DKIM1 TXT record supplied.",
      remediation: "Publish a 2048-bit RSA DKIM selector record.",
    });
  } else {
    const mP = dkimRecords[0].match(/\bp\s*=\s*([A-Za-z0-9+/=\s]*)/);
    const pVal = mP ? mP[1].trim() : "";
    if (!pVal) {
      findings.push({
        severity: "CRITICAL",
        code: "DKIM_REVOKED_EMPTY_KEY",
        detail: "DKIM 'p=' public key is empty (revoked selector)!",
        remediation: "Rotate to a fresh 2048-bit RSA DKIM key.",
      });
    } else {
      dkimBitsEstimated = estimateDkimRsaBits(pVal);
      if (dkimBitsEstimated > 0 && dkimBitsEstimated < 2048) {
        findings.push({
          severity: "HIGH",
          code: "DKIM_WEAK_RSA_KEY_LENGTH",
          detail: `Estimated DKIM RSA key is ~${dkimBitsEstimated} bits (< 2048-bit RFC 8301 minimum).`,
          remediation: "Upgrade DKIM selector to 2048-bit RSA.",
        });
      }
    }
  }

  if (!hasMtaSts) {
    findings.push({
      severity: "INFO",
      code: "MTA_STS_MISSING",
      detail: "Optional _mta-sts Strict Transport Security TXT record not present.",
      remediation: "Publish _mta-sts and _smtp._tls TXT records.",
    });
  }

  const penalty = findings.reduce(
    (acc, f) => acc + (f.severity === "CRITICAL" ? 35 : f.severity === "HIGH" ? 16 : f.severity === "WARN" ? 7 : 2),
    0
  );
  const deliverabilityScore = Math.max(0, Math.min(100, 100 - penalty));
  const grade =
    deliverabilityScore >= 96
      ? "A+"
      : deliverabilityScore >= 88
      ? "A"
      : deliverabilityScore >= 75
      ? "B"
      : deliverabilityScore >= 60
      ? "C"
      : deliverabilityScore >= 40
      ? "D"
      : "F";

  const hardenedBindZone = buildHardenedDnsZoneBrowser(dom, espDetected.slice(0, 2));
  const markdownReport = [
    `# DnsGuard Deliverability Audit: ${dom} — Grade ${grade} (${deliverabilityScore}/100)`,
    "",
    `- SPF DNS Lookups: ${spfLookupsEstimated}/10 · DMARC: ${dmarcPolicy} · DKIM: ${dkimBitsEstimated || "N/A"} bits · BIMI: ${hasBimi}`,
    "",
    "## Findings",
    ...(findings.length
      ? findings.map((f) => `- [${f.severity}] ${f.code}: ${f.detail} (Fix: ${f.remediation})`)
      : ["- Passed all SPF, DKIM, DMARC & MTA-STS inbox-placement checks!"]),
  ].join("\n");

  return {
    domain: dom,
    spfLookupsEstimated,
    dmarcPolicy,
    dkimBitsEstimated,
    deliverabilityScore,
    grade,
    findings,
    hardenedBindZone,
    markdownReport,
  };
}
