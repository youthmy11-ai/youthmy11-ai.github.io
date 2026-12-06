/**
 * SpecDiff & OpenAPI Breaking-Change Auditor — Client-Side Engine (Web App #21)
 * Compares Old vs New OpenAPI 3.x or JSON Payloads, Recommends SemVer Bump & Builds PR Markdown
 */

import { validateLicenseKeyFormat } from "./checkout.js";

const HTTP_METHODS = ["get", "post", "put", "patch", "delete", "options", "head"];

function jsonType(val) {
  if (val === null) return "null";
  if (Array.isArray(val)) return "array";
  if (typeof val === "boolean") return "boolean";
  if (typeof val === "number") return Number.isInteger(val) ? "integer" : "number";
  if (typeof val === "string") return "string";
  if (typeof val === "object") return "object";
  return typeof val;
}

function diffJsonPayloads(oldV, newV, path, breaking, additive) {
  const tOld = jsonType(oldV);
  const tNew = jsonType(newV);
  const bothNum = (tOld === "integer" || tOld === "number") && (tNew === "integer" || tNew === "number");
  if (tOld !== tNew && !bothNum) {
    breaking.push(`Changed field type at \`${path}\`: \`${tOld}\` -> \`${tNew}\`.`);
    return;
  }

  if (tOld === "object" && tNew === "object") {
    for (const k of Object.keys(oldV).sort()) {
      const sub = `${path}.${k}`;
      if (!(k in newV)) {
        breaking.push(`Removed response/schema field \`${sub}\`.`);
      } else {
        diffJsonPayloads(oldV[k], newV[k], sub, breaking, additive);
      }
    }
    for (const k of Object.keys(newV).sort()) {
      if (!(k in oldV)) {
        additive.push(`Added optional/new field \`${path}.${k}\` (\`${jsonType(newV[k])}\`).`);
      }
    }
  } else if (tOld === "array" && tNew === "array" && oldV.length > 0 && newV.length > 0) {
    diffJsonPayloads(oldV[0], newV[0], `${path}[]`, breaking, additive);
  }
}

function diffSchemaObject(oldS, newS, ctx, isRequest, breaking, additive) {
  if (oldS.type && newS.type && oldS.type !== newS.type) {
    breaking.push(`${ctx}: schema \`type\` changed from \`${oldS.type}\` to \`${newS.type}\`.`);
  }
  const oldReq = new Set(oldS.required || []);
  const newReq = new Set(newS.required || []);
  if (isRequest) {
    for (const r of [...newReq].sort()) {
      if (!oldReq.has(r)) {
        breaking.push(`${ctx}: added new required request property \`${r}\`.`);
      }
    }
  }

  const oldProps = oldS.properties || {};
  const newProps = newS.properties || {};
  for (const p of Object.keys(oldProps).sort()) {
    if (!(p in newProps)) {
      breaking.push(`${ctx}: removed ${isRequest ? "accepted request" : "response"} property \`${p}\`.`);
    } else if (oldProps[p] && newProps[p] && typeof oldProps[p] === "object" && typeof newProps[p] === "object") {
      diffSchemaObject(oldProps[p], newProps[p], `${ctx}.${p}`, isRequest, breaking, additive);
    }
  }
  for (const p of Object.keys(newProps).sort()) {
    if (!(p in oldProps)) {
      if (isRequest && newReq.has(p)) continue;
      additive.push(`${ctx}: added property \`${p}\`.`);
    }
  }
}

export function diffApiContractsBrowser(oldJsonText, newJsonText) {
  const oldDoc = typeof oldJsonText === "string" ? JSON.parse(oldJsonText) : oldJsonText;
  const newDoc = typeof newJsonText === "string" ? JSON.parse(newJsonText) : newJsonText;

  const breaking = [];
  const additive = [];
  const isOpenApi =
    oldDoc &&
    newDoc &&
    typeof oldDoc === "object" &&
    typeof newDoc === "object" &&
    ("openapi" in oldDoc || "swagger" in oldDoc || "paths" in oldDoc);

  if (isOpenApi) {
    const oldPaths = oldDoc.paths || {};
    const newPaths = newDoc.paths || {};
    for (const p of Object.keys(oldPaths).sort()) {
      if (!(p in newPaths)) {
        breaking.push(`Removed endpoint path \`${p}\`.`);
        continue;
      }
      const oItem = oldPaths[p] || {};
      const nItem = newPaths[p] || {};
      for (const m of HTTP_METHODS) {
        if (m in oItem && !(m in nItem)) {
          breaking.push(`Removed HTTP operation \`${m.toUpperCase()} ${p}\`.`);
        } else if (!(m in oItem) && m in nItem) {
          additive.push(`Added HTTP operation \`${m.toUpperCase()} ${p}\`.`);
        } else if (m in oItem && m in nItem) {
          const opOld = oItem[m] || {};
          const opNew = nItem[m] || {};
          const lbl = `\`${m.toUpperCase()} ${p}\``;

          const rbOld = opOld?.requestBody?.content?.["application/json"]?.schema;
          const rbNew = opNew?.requestBody?.content?.["application/json"]?.schema;
          if (rbOld && rbNew) diffSchemaObject(rbOld, rbNew, `${lbl} requestBody`, true, breaking, additive);

          for (const code of ["200", "201"]) {
            const rsOld = opOld?.responses?.[code]?.content?.["application/json"]?.schema;
            const rsNew = opNew?.responses?.[code]?.content?.["application/json"]?.schema;
            if (rsOld && rsNew) diffSchemaObject(rsOld, rsNew, `${lbl} ${code} response`, false, breaking, additive);
          }
        }
      }
    }
    for (const p of Object.keys(newPaths).sort()) {
      if (!(p in oldPaths)) additive.push(`Added endpoint path \`${p}\`.`);
    }
  } else {
    diffJsonPayloads(oldDoc, newDoc, "$", breaking, additive);
  }

  const recommendedSemver = breaking.length > 0 ? "MAJOR" : additive.length > 0 ? "MINOR" : "PATCH";
  const compatibilityScore = Math.max(0, 100 - breaking.length * 25);
  const markdownReport = [
    `## API Contract Diff — Recommended Bump: \`${recommendedSemver}\` (Compatibility: \`${compatibilityScore}/100\`)`,
    "",
    `### Breaking Changes (${breaking.length})`,
    ...(breaking.length ? breaking.map((b) => `- [BREAKING] ${b}`) : ["- None detected (100% backward-compatible)."]),
    "",
    `### Non-Breaking Additions (${additive.length})`,
    ...(additive.length ? additive.map((a) => `- [ADDED] ${a}`) : ["- No additive schema changes."]),
  ].join("\n");

  return {
    mode: isOpenApi ? "openapi" : "json_payload",
    recommendedSemver,
    compatibilityScore,
    isBackwardCompatible: breaking.length === 0,
    breakingChanges: breaking,
    additiveChanges: additive,
    markdownReport,
  };
}

export function isSpecDiffPro(licenseKey = "") {
  const upper = String(licenseKey || "").trim().toUpperCase();
  return (
    validateLicenseKeyFormat(upper) &&
    (upper.startsWith("FS-PRO-SD-") || upper.startsWith("FS-PRO-BUNDLE-"))
  );
}
