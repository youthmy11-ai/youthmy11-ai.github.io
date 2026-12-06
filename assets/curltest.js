import { validateLicenseKeyFormat } from "./checkout.js";

export function isCurlTestPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-CT-") || upper.startsWith("FS-PRO-BUNDLE-");
}

function tokenizeCurl(raw) {
  const norm = String(raw || "").replace(/\\\r?\n/g, " ").trim();
  const out = [];
  const re = /'([^']*)'|"((?:\\.|[^"\\])*)"|(\S+)/g;
  for (const m of norm.matchAll(re)) {
    if (m[1] !== undefined) out.push(m[1]);
    else if (m[2] !== undefined) out.push(m[2].replace(/\\"/g, '"'));
    else out.push(m[3]);
  }
  return out;
}

export function compileCurlToSuitesBrowser(rawCurl) {
  let tokens = tokenizeCurl(rawCurl);
  if (tokens[0]?.toLowerCase() === "curl") tokens = tokens.slice(1);

  let method = "";
  let url = "";
  const headers = {};
  let body = null;
  let secretsParameterized = 0;

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if ((t === "-X" || t === "--request") && tokens[i + 1]) {
      method = tokens[++i].toUpperCase();
    } else if ((t === "-H" || t === "--header") && tokens[i + 1]) {
      const h = tokens[++i];
      const idx = h.indexOf(":");
      if (idx > 0) headers[h.slice(0, idx).trim()] = h.slice(idx + 1).trim();
    } else if (["-d", "--data", "--data-raw", "--data-binary", "--json"].includes(t) && tokens[i + 1]) {
      body = tokens[++i];
      if (t === "--json" && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
    } else if (/^https?:\/\//i.test(t)) {
      url = t;
    }
  }
  if (!url) throw new Error("No http:// or https:// URL found in cURL command");
  if (!method) method = body !== null ? "POST" : "GET";

  const hdrTs = [];
  const hdrPy = [];
  for (const [k, v] of Object.entries(headers)) {
    if (/^(?:authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token)$/i.test(k)) {
      secretsParameterized += 1;
      if (k.toLowerCase() === "authorization" && /^bearer\s+/i.test(v)) {
        hdrTs.push(`      ${JSON.stringify(k)}: \`Bearer \${process.env.API_TOKEN ?? 'test-token'}\`,`);
        hdrPy.push(`        ${JSON.stringify(k)}: f"Bearer {os.environ.get('API_TOKEN', 'test-token')}",`);
      } else {
        hdrTs.push(`      ${JSON.stringify(k)}: process.env.API_SECRET_HEADER ?? 'redacted',`);
        hdrPy.push(`        ${JSON.stringify(k)}: os.environ.get('API_SECRET_HEADER', 'redacted'),`);
      }
    } else {
      hdrTs.push(`      ${JSON.stringify(k)}: ${JSON.stringify(v)},`);
      hdrPy.push(`        ${JSON.stringify(k)}: ${JSON.stringify(v)},`);
    }
  }

  let parsedJson = null;
  if (body) {
    try { parsedJson = JSON.parse(body); } catch { parsedJson = null; }
  }
  const dataTs = parsedJson !== null ? `,\n    data: ${JSON.stringify(parsedJson)}` : body !== null ? `,\n    data: ${JSON.stringify(body)}` : "";

  const playwrightSpecTs = `import { test, expect } from '@playwright/test';

test('${method} ${url} contract check', async ({ request }) => {
  const res = await request.${method.toLowerCase()}(${JSON.stringify(url)}, {
    headers: {
${hdrTs.join("\n")}
    }${dataTs}
  });
  expect(res.status()).toBeLessThan(400);
});`;

  const k6LoadJs = `import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  vus: 20,
  duration: '30s',
  thresholds: { http_req_failed: ['rate<0.01'], http_req_duration: ['p(95)<300'] },
};

export default function () {
  const res = http.request(${JSON.stringify(method)}, ${JSON.stringify(url)}, ${body !== null ? JSON.stringify(body) : "null"}, {
    headers: { Authorization: \`Bearer \${__ENV.API_TOKEN || 'test-token'}\` },
  });
  check(res, { 'status < 400': (r) => r.status < 400 });
  sleep(0.2);
}`;

  const pytestPy = `import os\nimport httpx\n\ndef test_endpoint_contract() -> None:\n    headers = {\n${hdrPy.join("\n")}\n    }\n    resp = httpx.request(${JSON.stringify(method)}, ${JSON.stringify(url)}, headers=headers, timeout=15.0)\n    assert resp.status_code < 400`;

  return { method, url, secretsParameterized, playwrightSpecTs, k6LoadJs, pytestPy };
}
