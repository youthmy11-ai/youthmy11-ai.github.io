import { validateLicenseKeyFormat } from "./checkout.js";

export function isFastApiGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-FA-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const FASTAPI_DEBUG_OR_OPEN_DOCS_RE = /FastAPI\s*\(\s*(?:debug\s*=\s*True|\s*\))/i;
const ASYNC_DEF_SYNC_BLOCK_RE = /async\s+def\s+[A-Za-z0-9_]+[\s\S]{0,260}?(?:\brequests\.(?:get|post|put|delete)\s*\(|\btime\.sleep\s*\()/;
const ORM_RETURN_WITHOUT_RESPONSE_MODEL_RE = /@(?:app|router)\.(?:get|post|put|patch)\s*\((?![^)]*response_model)[^)]*\)[\s\S]{0,260}?\.query\s*\(/;
const PYDANTIC_EXTRA_ALLOW_RE = /extra\s*=\s*["']allow["']/i;

export function buildHardenedFastApiBlueprintBrowser() {
  return `# Hardened FastAPI + Pydantic v2 Router: Gated /docs + Async httpx + Explicit response_model + extra='forbid'
IS_PROD = os.getenv("ENV") == "production"
app = FastAPI(
    docs_url=None if IS_PROD else "/docs",
    redoc_url=None if IS_PROD else "/redoc",
    openapi_url=None if IS_PROD else "/openapi.json",
)

class UpdateProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    bio: str

@app.get("/users/{user_id}", response_model=UserPublicOut)
async def get_user_profile(user_id: str, current: User = Depends(require_user)):
    async with httpx.AsyncClient(timeout=5.0) as client:
        await client.get("https://crm.internal/lookup")
    return await fetch_public_user_dto(user_id, tenant_id=current.tenant_id)`;
}

export function auditFastApiCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("#"))
    .join("\n");

  const findings = [];

  if (FASTAPI_DEBUG_OR_OPEN_DOCS_RE.test(active)) {
    findings.push({
      ruleId: "FA_DEBUG_ENABLED_OR_UNPROTECTED_OPENAPI_DOCS",
      severity: "critical",
      title: "`FastAPI(debug=True)` or ungated `FastAPI()` exposes stack tracebacks & full `/docs` + `/openapi.json`!",
      remediation: "Set `debug=False` and gate `docs_url`, `redoc_url`, and `openapi_url` to `None` in production.",
    });
  }

  if (ASYNC_DEF_SYNC_BLOCK_RE.test(active)) {
    findings.push({
      ruleId: "FA_SYNC_BLOCKING_IO_INSIDE_ASYNC_DEF_FREEZES_UVLOOP",
      severity: "critical",
      title: "`async def` endpoint calls synchronous `requests.*` or `time.sleep()`, freezing the entire `uvloop` worker!",
      remediation: "Use async `httpx.AsyncClient` / `asyncio.sleep` inside `async def` routes, or declare sync I/O routes with `def`.",
    });
  }

  if (ORM_RETURN_WITHOUT_RESPONSE_MODEL_RE.test(active)) {
    findings.push({
      ruleId: "FA_ROUTE_MISSING_RESPONSE_MODEL_ORM_FIELD_LEAK",
      severity: "high",
      title: "Route returns raw SQLAlchemy ORM entity without `response_model=...`, risking `hashed_password` leaks!",
      remediation: "Bind an explicit Pydantic `response_model=UserPublicOut` DTO excluding credential columns.",
    });
  }

  if (PYDANTIC_EXTRA_ALLOW_RE.test(active)) {
    findings.push({
      ruleId: "FA_PYDANTIC_EXTRA_ALLOW_MASS_ASSIGNMENT",
      severity: "medium",
      title: "Pydantic model sets `ConfigDict(extra='allow')`, accepting arbitrary attacker-supplied fields!",
      remediation: "Enforce `ConfigDict(extra='forbid')` across all inbound request Pydantic v2 models.",
    });
  }

  const weights = { critical: 35, high: 20, medium: 15 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    findings,
    hardenedFastApi: buildHardenedFastApiBlueprintBrowser(),
  };
}
