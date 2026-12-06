import { validateLicenseKeyFormat } from "./checkout.js";

export function isRlsGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-RL-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const CREATE_PUBLIC_TABLE_RE = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?([a-zA-Z0-9_]+)/gi;
const ENABLE_RLS_RE = /ALTER\s+TABLE\s+(?:ONLY\s+)?(?:public\.)?([a-zA-Z0-9_]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi;
const CLIENT_SERVICE_ROLE_RE = /(?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_)[A-Z0-9_]*SERVICE_(?:ROLE|KEY)/i;
const USER_METADATA_POLICY_RE = /(?:user_metadata|raw_user_meta_data)/i;
const SEC_DEFINER_RE = /SECURITY\s+DEFINER(?![\s\S]{0,80}?SET\s+search_path)/i;
const BARE_AUTH_UID_RE = /(?<!select\s)auth\.uid\s*\(\s*\)/i;

export function buildHardenedRlsSqlBrowser() {
  return `-- Hardened Supabase / Postgres RLS (InitPlan Cached + app_metadata + Locked search_path)
CREATE TABLE public.customer_invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  amount_cents integer NOT NULL
);
ALTER TABLE public.customer_invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.customer_invoices FORCE ROW LEVEL SECURITY;

CREATE POLICY "owner_or_verified_admin" ON public.customer_invoices
  FOR SELECT TO authenticated
  USING (
    (select auth.uid()) = user_id
    OR ((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'admin'
  );

CREATE FUNCTION public.promote_tenant() RETURNS void
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
BEGIN
  UPDATE public.customer_invoices SET amount_cents = amount_cents WHERE false;
END; $$;`;
}

export function auditRlsSqlBrowser(rawText) {
  const raw = String(rawText || "");
  const active = raw
    .split(/\r?\n/)
    .filter((ln) => !ln.trim().startsWith("--"))
    .join("\n");

  const created = new Set();
  for (const m of active.matchAll(CREATE_PUBLIC_TABLE_RE)) {
    created.add(m[1].toLowerCase());
  }
  const rlsEnabled = new Set();
  for (const m of active.matchAll(ENABLE_RLS_RE)) {
    rlsEnabled.add(m[1].toLowerCase());
  }
  const unprotectedTables = [...created].filter((t) => !rlsEnabled.has(t)).sort();

  const findings = [];

  if (unprotectedTables.length > 0) {
    findings.push({
      ruleId: "RL_PUBLIC_TABLE_MISSING_ENABLE_RLS",
      severity: "critical",
      title: `Public table(s) \`${unprotectedTables.join(", ")}\` lack \`ALTER TABLE ... ENABLE ROW LEVEL SECURITY\` — exposed to anonymous PostgREST reads/writes!`,
      remediation: "Run `ALTER TABLE public.<table> ENABLE ROW LEVEL SECURITY;` on every `public` schema table.",
    });
  }

  if (CLIENT_SERVICE_ROLE_RE.test(raw)) {
    findings.push({
      ruleId: "RL_CLIENT_EXPOSED_SUPABASE_SERVICE_ROLE_KEY",
      severity: "critical",
      title: "`NEXT_PUBLIC_` / `VITE_` / `EXPO_PUBLIC_` variable exposes `SERVICE_ROLE` key to browsers — bypasses 100% of RLS policies!",
      remediation: "Keep `SUPABASE_SERVICE_ROLE_KEY` strictly server-only; expose only the `anon` key to clients.",
    });
  }

  if (USER_METADATA_POLICY_RE.test(active)) {
    findings.push({
      ruleId: "RL_USER_METADATA_PRIVILEGE_ESCALATION",
      severity: "critical",
      title: "RLS policy trusts mutable `user_metadata` (`raw_user_meta_data`) — any user can call `auth.updateUser({ data: { role: 'admin' } })`!",
      remediation: "Store authorization roles strictly in server-controlled `app_metadata` (`raw_app_meta_data`).",
    });
  }

  if (SEC_DEFINER_RE.test(active)) {
    findings.push({
      ruleId: "RL_SECURITY_DEFINER_MISSING_SEARCH_PATH",
      severity: "high",
      title: "`SECURITY DEFINER` function omits `SET search_path = ''` — vulnerable to schema-shadowing privilege escalation",
      remediation: "Add `SET search_path = ''` and schema-qualify all table references (`public.<table>`).",
    });
  }

  if (BARE_AUTH_UID_RE.test(active)) {
    findings.push({
      ruleId: "RL_UNCACHED_BARE_AUTH_UID_PER_ROW_EVAL",
      severity: "medium",
      title: "Bare `auth.uid()` inside RLS `USING` re-evaluates per row instead of Postgres `InitPlan` caching (`10x-100x` slower)",
      remediation: "Wrap helper calls as `(select auth.uid())` and index the `user_id` column.",
    });
  }

  const weights = { critical: 35, high: 18, medium: 10 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] || 10), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 96 ? "A+" : score >= 88 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "F";

  return {
    score,
    grade,
    unprotectedTables,
    findings,
    hardenedRlsSql: buildHardenedRlsSqlBrowser(),
  };
}
