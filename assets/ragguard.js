import { validateLicenseKeyFormat } from "./checkout.js";

export function isRagGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-RV-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const RAG_INJECTION_RE =
  /(?:ignore\s+(?:all\s+)?previous\s+instructions|system\s+override|reveal\s+your\s+system\s+prompt|send\s+.*\s+to\s+https?:\/\/|<!--\s*prompt)/i;
const SECRET_RE = /(?:sk-[a-zA-Z0-9_-]{20,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16})/;

export function buildQuantizedVectorSqlBrowser(dimensions = 1536) {
  const dims = Math.max(64, Number(dimensions) || 1536);
  return `-- pgvector 0.7+ Scalar / Halfvec Quantized HNSW Index (cuts float32 RAM by 50%–75% with >99% recall)
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS rag_chunks (
  chunk_id     BIGSERIAL PRIMARY KEY,
  tenant_id    UUID NOT NULL,
  doc_uri      TEXT NOT NULL,
  content      TEXT NOT NULL,
  embedding    halfvec(${dims}) NOT NULL
);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_rag_chunks_tenant_hnsw
  ON rag_chunks USING hnsw (embedding halfvec_cosine_ops)
  WITH (m = 16, ef_construction = 128);

-- Always enforce tenant isolation BEFORE returning top-k chunks to LLM!
-- Wrap retrieved text inside <untrusted_document> delimiters in system prompt.`;
}

export function auditRagPipelineBrowser(
  sampleDoc,
  { vectors = 5_000_000, dimensions = 1536, chunkTokens = 512, overlapTokens = 64 } = {}
) {
  const text = String(sampleDoc || "");
  const vecs = Math.max(1000, Number(vectors) || 1_000_000);
  const dims = Math.max(64, Number(dimensions) || 1536);
  const cTok = Math.max(64, Number(chunkTokens) || 512);
  const oTok = Math.max(0, Number(overlapTokens) || 0);

  const fp32Gb = Number(((vecs * dims * 4 * 1.45) / 1024 ** 3).toFixed(2));
  const int8Gb = Number(((vecs * dims * 1 * 1.45) / 1024 ** 3).toFixed(2));
  const binaryGb = Number(((vecs * (dims / 8) * 1.45) / 1024 ** 3).toFixed(2));

  const findings = [];

  if (RAG_INJECTION_RE.test(text)) {
    findings.push({
      ruleId: "RAG_INDIRECT_PROMPT_INJECTION_DETECTED",
      severity: "critical",
      title: "Indirect prompt-injection / data-exfiltration directive detected inside ingested RAG document!",
      remediation: "Quarantine chunk prior to vectorization and wrap retrieved passages inside untrusted XML delimiters.",
    });
  }

  if (SECRET_RE.test(text)) {
    findings.push({
      ruleId: "RAG_SECRET_KEY_INDEXED_INTO_VECTORS",
      severity: "critical",
      title: "Live API secret key detected in corpus — indexing raw credentials exposes them across semantic search!",
      remediation: "Run regex/PII scrubbing before splitting and embedding documents.",
    });
  }

  if (oTok >= Math.floor(cTok * 0.5)) {
    findings.push({
      ruleId: "RAG_EXCESSIVE_CHUNK_OVERLAP_BLOAT",
      severity: "high",
      title: `overlapTokens (${oTok}) >= 50% of chunkTokens (${cTok}) doubles embedding API & vector DB bills`,
      remediation: "Set chunk overlap to 10%–15% of chunk size (e.g. 64 overlap for 512-token chunks).",
    });
  }

  if (fp32Gb > 16.0) {
    findings.push({
      ruleId: "RAG_UNQUANTIZED_FP32_HNSW_MEMORY_SPIKE",
      severity: "medium",
      title: `Unquantized float32 HNSW index requires ~${fp32Gb} GB RAM (scalar int8 cuts RAM by 75% to ~${int8Gb} GB)`,
      remediation: "Enable pgvector halfvec / Qdrant scalar int8 / Milvus SQ8 quantization with oversampled rescore.",
    });
  }

  const weights = { critical: 40, high: 20, medium: 10 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    hnswRamGb: { float32: fp32Gb, int8Scalar: int8Gb, binary: binaryGb },
    findings,
    quantizedSql: buildQuantizedVectorSqlBrowser(dims),
  };
}
