import { validateLicenseKeyFormat } from "./checkout.js";

export function isTypeForgePro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-TF-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const ISO_DT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/;

function inferFormat(val) {
  if (UUID_RE.test(val)) return "uuid";
  if (EMAIL_RE.test(val)) return "email";
  if (ISO_DT_RE.test(val)) return "date-time";
  if (/^https?:\/\//i.test(val)) return "uri";
  return null;
}

function toZod(val) {
  if (val === null) return "z.null()";
  if (typeof val === "boolean") return "z.boolean()";
  if (typeof val === "number") return Number.isInteger(val) ? "z.number().int()" : "z.number()";
  if (typeof val === "string") {
    const fmt = inferFormat(val);
    if (fmt === "uuid") return "z.string().uuid()";
    if (fmt === "email") return "z.string().email()";
    if (fmt === "date-time") return "z.string().datetime()";
    if (fmt === "uri") return "z.string().url()";
    return "z.string()";
  }
  if (Array.isArray(val)) return `z.array(${val.length ? toZod(val[0]) : "z.unknown()"})`;
  if (typeof val === "object") {
    const props = Object.entries(val)
      .map(([k, v]) => `${JSON.stringify(k)}: ${toZod(v)}`)
      .join(", ");
    return `z.object({ ${props} }).strict()`;
  }
  return "z.unknown()";
}

function toTs(val) {
  if (val === null) return "null";
  if (typeof val === "boolean") return "boolean";
  if (typeof val === "number") return "number";
  if (typeof val === "string") return "string";
  if (Array.isArray(val)) return `Array<${val.length ? toTs(val[0]) : "unknown"}>`;
  if (typeof val === "object") {
    const props = Object.entries(val)
      .map(([k, v]) => `${JSON.stringify(k)}: ${toTs(v)}`)
      .join("; ");
    return `{ ${props} }`;
  }
  return "unknown";
}

function toPyType(val) {
  if (val === null) return "None";
  if (typeof val === "boolean") return "bool";
  if (typeof val === "number") return Number.isInteger(val) ? "int" : "float";
  if (typeof val === "string") return "str";
  if (Array.isArray(val)) return `list[${val.length ? toPyType(val[0]) : "Any"}]`;
  if (typeof val === "object") return "dict[str, Any]";
  return "Any";
}

function toJsonSchema(val) {
  if (val === null) return { type: "null" };
  if (typeof val === "boolean") return { type: "boolean" };
  if (typeof val === "number") return { type: Number.isInteger(val) ? "integer" : "number" };
  if (typeof val === "string") {
    const fmt = inferFormat(val);
    return fmt ? { type: "string", format: fmt } : { type: "string" };
  }
  if (Array.isArray(val)) return { type: "array", items: val.length ? toJsonSchema(val[0]) : {} };
  if (typeof val === "object") {
    const properties = {};
    for (const [k, v] of Object.entries(val)) properties[k] = toJsonSchema(v);
    return {
      type: "object",
      additionalProperties: false,
      required: Object.keys(val),
      properties,
    };
  }
  return {};
}

export function compileJsonToSchemasBrowser(rawJson, rootName = "PayloadContract") {
  const data = JSON.parse(rawJson);
  const sample = Array.isArray(data) && data.length && typeof data[0] === "object" && data[0] !== null ? data[0] : data;

  const zodSchemaTs = `import { z } from 'zod';\n\nexport const ${rootName}Schema = ${toZod(sample)};\nexport type ${rootName} = z.infer<typeof ${rootName}Schema>;`;
  const typescriptType = `export type ${rootName} = ${toTs(sample)};`;

  const pyFields =
    sample && typeof sample === "object" && !Array.isArray(sample)
      ? Object.entries(sample).map(([k, v]) => `    ${k.replace(/[^a-zA-Z0-9_]/g, "_")}: ${toPyType(v)}`)
      : [`    value: ${toPyType(sample)}`];
  const pydanticV2Py = `from typing import Any\nfrom pydantic import BaseModel, ConfigDict\n\nclass ${rootName}(BaseModel):\n    model_config = ConfigDict(extra='forbid')\n${pyFields.join("\n")}`;

  const jsonSchema2020 = {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    title: rootName,
    ...toJsonSchema(sample),
  };

  return {
    rootName,
    fieldCount: sample && typeof sample === "object" && !Array.isArray(sample) ? Object.keys(sample).length : 1,
    zodSchemaTs,
    typescriptType,
    pydanticV2Py,
    jsonSchema2020,
  };
}
