import { renderQrSvg } from "./qr.js";

/**
 * Official Public Receiving Destinations & Storefront Catalog
 * Zero secrets, private keys, or internal host details.
 */
export const OFFICIAL_CHANNELS = Object.freeze({
  usdtBep20: "0x0a1e9c96755a7962306cf2ca9a80113a61559852",
  bscUsdtContract: "0x55d398326f99059fF775485246999027B3197955",
  bscChainId: 56,
  usdtDecimals: 18,
  solanaUsdc: "BSdWMAHHsygetguA1ioynXQcgYMYeJHstEqAk7fNpJSx",
  solanaUsdcMint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
  usdtTrc20: "TGVUMYRwTqrCGzrPNW5V2bhrBNtsKgFcn7",
  binanceUid: "1179819899",
  binanceNickname: "vin9",
  paypalEmail: "min4444st@gmail.com",
  supportEmail: "youthmy11@gmail.com",
});

export const BSC_RPC_ENDPOINTS = Object.freeze([
  "https://bsc-dataseed.binance.org",
  "https://bsc-dataseed1.defibit.io",
  "https://bsc-rpc.publicnode.com",
]);

export const SOLANA_RPC_ENDPOINTS = Object.freeze([
  "https://solana-rpc.publicnode.com",
  "https://api.zan.top/solana-mainnet",
  "https://api.mainnet-beta.solana.com",
]);

export const ERC20_TRANSFER_TOPIC0 =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

export const PRODUCTS = Object.freeze({
  CB: {
    sku: "CB",
    name: "CryptoBill Forge Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline: "Unlimited line items, white-label branding & batch invoice templates.",
    launchUrl: "cryptobill.html",
    repoUrl: "https://github.com/youthmy11-ai/youthmy11-ai.github.io",
    deliveryHint:
      "Unlocks instantly in this browser via License Key + backup JSON receipt.",
  },
  AS: {
    sku: "AS",
    name: "AutoShorts Studio Pro",
    priceUsd: 19,
    billing: "Lifetime License",
    tagline:
      "Desktop GUI & CLI v1.2.0 for 9:16/16:9/1:1 batch videos, SHA-256 deduplication, beat audio slicing & 1080x1920 Safe-Zone .ASS/.SRT captions.",
    launchUrl: "downloads/AutoShorts-Studio-v1.2.0.zip",
    repoUrl: "https://github.com/youthmy11-ai/autoshorts-studio",
    deliveryHint:
      "Instant self-serve unlock: download AutoShorts Studio v1.2.0 ZIP and paste your FS-PRO key into the Pro License tab (zero wait).",
  },
  WL: {
    sku: "WL",
    name: "WebLead & Table Extractor Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Chrome MV3 Extension v1.2.0 to extract web tables, ARIA grids, JSON-LD & B2B-scored leads with 1-click PromptVault CSV export.",
    launchUrl: "https://github.com/youthmy11-ai/weblead-extractor",
    repoUrl: "https://github.com/youthmy11-ai/weblead-extractor",
    deliveryHint:
      "Install v1.2.0 Edition from GitHub and activate unlimited Pro exports & PromptVault CSV handoffs with your License Key.",
  },
  PL: {
    sku: "PL",
    name: "PlayLaunch & Android 16KB Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Desktop GUI & CLI for Google Play 16 KB ELF preflight, Manifest privacy audits & 500-code 4-lang promo portals.",
    launchUrl: "android-studio/playlaunch-tracker.html",
    repoUrl: "https://youthmy11-ai.github.io/android-studio/playlaunch-tracker.html",
    deliveryHint:
      "Download PlayLaunch Studio ZIP and activate 500-code portals & batch Release Dossiers offline.",
  },
  PV: {
    sku: "PV",
    name: "PromptVault & Agent Rules Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline SQLite AI prompt vault, 500-row CSV lead-to-prompt batch compiler & .cursorrules / AGENTS.md generator.",
    launchUrl: "promptvault.html",
    repoUrl: "https://youthmy11-ai.github.io/promptvault.html",
    deliveryHint:
      "Unlocks 250-row browser CSV batching + 500-row Desktop PromptVault Studio Pro.",
  },
  SP: {
    sku: "SP",
    name: "SnapPress & Storefront Asset Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline EXIF GPS stripper, WebP/PNG compressor & simultaneous multi-marketplace cover exporter (500 images/batch).",
    launchUrl: "snappress.html",
    repoUrl: "https://youthmy11-ai.github.io/snappress.html",
    deliveryHint:
      "Unlocks SnapPress Web Pro + 500-image Desktop SnapPress Studio Pro immediately.",
  },
  DC: {
    sku: "DC",
    name: "DocuClean & Client Report Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Markdown-to-A4 PDF client report builder with secret redaction, 200-doc batch export & 100% white-label agency branding.",
    launchUrl: "docuclean.html",
    repoUrl: "https://youthmy11-ai.github.io/docuclean.html",
    deliveryHint:
      "Unlocks 100% white-label agency headers in DocuClean Web + 200-doc Desktop Studio Pro.",
  },
  SS: {
    sku: "SS",
    name: "SchemaSEO & llms.txt Auditor Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline HTML SEO, Schema.org JSON-LD, GPTBot/ClaudeBot robots.txt & llms.txt auditor (250-page batch + starter pack).",
    launchUrl: "schemaseo.html",
    repoUrl: "https://youthmy11-ai.github.io/schemaseo.html",
    deliveryHint:
      "Unlocks SchemaSEO Web Pro starter pack + 250-page Desktop SchemaSEO Studio Pro immediately.",
  },
  HR: {
    sku: "HR",
    name: "HookReplay & Webhook HMAC Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Stripe, GitHub, Lemon Squeezy & Shopify HMAC-SHA256 webhook signer, verifier & 1,000-event SQLite listener.",
    launchUrl: "hookreplay.html",
    repoUrl: "https://youthmy11-ai.github.io/hookreplay.html",
    deliveryHint:
      "Unlocks HookReplay Pro 1,000-event SQLite WAL capture server & QA replay exports immediately.",
  },
  QC: {
    sku: "QC",
    name: "QrCampaign & UTM Link Card Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Permanent offline ISO/IEC 18004 vector SVG QR generator, GA4 UTM PII hygiene auditor & 500-row CSV campaign batcher.",
    launchUrl: "qrcampaign.html",
    repoUrl: "https://youthmy11-ai.github.io/qrcampaign.html",
    deliveryHint:
      "Unlocks QrCampaign Pro 500-row CSV vector QR campaign batch exports immediately.",
  },
  DV: {
    sku: "DV",
    name: "DataVault & CSV-to-SQLite Query Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline CSV-to-SQLite 1,000,000-row importer, SQLite/Postgres/MySQL typed schema builder & PII staging masker.",
    launchUrl: "datavault.html",
    repoUrl: "https://youthmy11-ai.github.io/datavault.html",
    deliveryHint:
      "Unlocks DataVault Web Pro (10,000 rows) + 1,000,000-row Desktop SQLite WAL Importer immediately.",
  },
  HS: {
    sku: "HS",
    name: "HarShield & Support Bundle Sanitizer Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Chrome/Firefox .HAR & .LOG credential scrubber stripping Cookies, Bearer JWTs, OAuth tokens & passwords.",
    launchUrl: "harshield.html",
    repoUrl: "https://youthmy11-ai.github.io/harshield.html",
    deliveryHint:
      "Unlocks 100-file Support Bundle Batch Scrubber & SHA-256 Compliance Certificate exports immediately.",
  },
  CP: {
    sku: "CP",
    name: "CronPulse & Job Scheduler Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline 5-field Cron simulator, :00 thundering-herd fleet auditor & systemd / GitHub Actions / Windows exporter.",
    launchUrl: "cronpulse.html",
    repoUrl: "https://youthmy11-ai.github.io/cronpulse.html",
    deliveryHint:
      "Unlocks 200-job CSV fleet collision auditor & 20-run horizon simulator immediately.",
  },
  SD: {
    sku: "SD",
    name: "SpecDiff & OpenAPI Contract Auditor Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline OpenAPI 3.x & JSON payload breaking-change detector, SemVer MAJOR/MINOR/PATCH advisor & 50-service gate.",
    launchUrl: "specdiff.html",
    repoUrl: "https://youthmy11-ai.github.io/specdiff.html",
    deliveryHint:
      "Unlocks 50-microservice batch contract diffing & Markdown PR Release Notes immediately.",
  },
  LS: {
    sku: "LS",
    name: "LocaleSync & i18n Missing-Key Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline JSON, Flutter ARB, Chrome MV3 & Gettext PO i18n auditor, {var}/%s crash guard & 50-locale Translator CSV batcher.",
    launchUrl: "localesync.html",
    repoUrl: "https://youthmy11-ai.github.io/localesync.html",
    deliveryHint:
      "Unlocks 50-locale directory batch auditing & bidirectional Translator CSV merge immediately.",
  },
  LA: {
    sku: "LA",
    name: "LicenseAudit & CycloneDX SBOM Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline AGPL/GPL/SSPL/BUSL copyleft lockfile scanner, CycloneDX 1.5 SBOM exporter & 50-lockfile monorepo auditor.",
    launchUrl: "licenseaudit.html",
    repoUrl: "https://youthmy11-ai.github.io/licenseaudit.html",
    deliveryHint:
      "Unlocks 50-lockfile monorepo compliance auditing, CycloneDX 1.5 SBOMs & THIRD-PARTY-NOTICES exports immediately.",
  },
  SE: {
    sku: "SE",
    name: "SqlExplain & Composite Index Advisor Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline PostgreSQL/MySQL/SQLite ESR index synthesizer, EXPLAIN plan parser & 200-query left-prefix deduplicator.",
    launchUrl: "sqlexplain.html",
    repoUrl: "https://youthmy11-ai.github.io/sqlexplain.html",
    deliveryHint:
      "Unlocks 200-query workload migration deduplication & live SQLite EXPLAIN benchmarking immediately.",
  },
  HG: {
    sku: "HG",
    name: "HeaderGuard & CSP Security Headers Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline CSP/HSTS/CORS pentest grader, SRI sha384 calculator & 5-platform Nginx/Cloudflare/Vercel/Next.js/Caddy builder.",
    launchUrl: "headerguard.html",
    repoUrl: "https://youthmy11-ai.github.io/headerguard.html",
    deliveryHint:
      "Unlocks simultaneous 5-platform config export & 100-endpoint SOC2 pentest matrix immediately.",
  },
  CG: {
    sku: "CG",
    name: "ComposeGuard & Docker Hardening Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline CIS Docker Benchmark & UFW 0.0.0.0:5432 port-bypass auditor, auto-hardener & 50-stack fleet scanner.",
    launchUrl: "composeguard.html",
    repoUrl: "https://youthmy11-ai.github.io/composeguard.html",
    deliveryHint:
      "Unlocks 50-stack fleet directory auditing & auto-hardened Compose/Dockerfile exports immediately.",
  },
  LP: {
    sku: "LP",
    name: "LogPulse & Access Log Forensics Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Nginx/Apache/NDJSON p95/p99 latency & OWASP exploit analyzer + Cloudflare WAF / UFW blocklist exporter.",
    launchUrl: "logpulse.html",
    repoUrl: "https://youthmy11-ai.github.io/logpulse.html",
    deliveryHint:
      "Unlocks 1,000,000-line streaming .log/.gz directory forensics & GDPR IP-anonymized incident reports immediately.",
  },
  JA: {
    sku: "JA",
    name: "JwtAuth & OIDC Security Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline RFC 8725 JWT pentest auditor, alg:none / jku / kid scanner, weak HS256 secret cracker & CSPRNG token minter.",
    launchUrl: "jwtauth.html",
    repoUrl: "https://youthmy11-ai.github.io/jwtauth.html",
    deliveryHint:
      "Unlocks HS256/HS384/HS512 CSPRNG token minting & 200-token QA batch file auditing immediately.",
  },
  DG: {
    sku: "DG",
    name: "DnsGuard Email Deliverability Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline RFC 7208 SPF 10-DNS-lookup auditor, DKIM 2048-bit checker, DMARC p=reject & MTA-STS/BIMI zone builder.",
    launchUrl: "dnsguard.html",
    repoUrl: "https://youthmy11-ai.github.io/dnsguard.html",
    deliveryHint:
      "Unlocks 100-domain agency cold-email fleet auditing & Cloudflare/BIND zone batch exports immediately.",
  },
  RB: {
    sku: "RB",
    name: "RegexBench & ReDoS Security Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline O(2^n) ReDoS catastrophic backtracking detector, bounded micro-benchmarker & 200-pattern codebase scanner.",
    launchUrl: "regexbench.html",
    repoUrl: "https://youthmy11-ai.github.io/regexbench.html",
    deliveryHint:
      "Unlocks 200-pattern repository regex security scanning & safe linear pattern batch rewrites immediately.",
  },
  ES: {
    sku: "ES",
    name: "EnvSync & Config Drift Validator Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline .env.example vs .env.production drift validator, DEBUG=true/localhost guard & 50-service monorepo scanner.",
    launchUrl: "envsync.html",
    repoUrl: "https://youthmy11-ai.github.io/envsync.html",
    deliveryHint:
      "Unlocks 50-service monorepo .env drift gates & TypeScript startup guard batch exports immediately.",
  },
  PM: {
    sku: "PM",
    name: "PiiMask & GDPR Synthetic Data Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline salted HMAC GDPR/HIPAA anonymizer preserving SQL/CSV foreign-key JOINs & Luhn credit card checksums.",
    launchUrl: "piimask.html",
    repoUrl: "https://youthmy11-ai.github.io/piimask.html",
    deliveryHint:
      "Unlocks multi-file relational directory anonymization with shared HMAC salt immediately.",
  },
  MA: {
    sku: "MA",
    name: "MockApi & OpenAPI Chaos Stub Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline OpenAPI 3.x typed mock synthesizer, MSW v2 / Playwright generator & local CORS + Chaos 503 HTTP server.",
    launchUrl: "mockapi.html",
    repoUrl: "https://youthmy11-ai.github.io/mockapi.html",
    deliveryHint:
      "Unlocks 200-route OpenAPI compilation & Chaos latency/503 fault injection on the local mock server.",
  },
  GA: {
    sku: "GA",
    name: "GitAudit & Pre-Commit Repo Guard Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline staged git diff secret/conflict/.env blocker, contractor email guard & 50-repo workspace scanner.",
    launchUrl: "gitaudit.html",
    repoUrl: "https://youthmy11-ai.github.io/gitaudit.html",
    deliveryHint:
      "Unlocks 50-repository contractor hygiene scanning & POSIX pre-commit hook fleet installers immediately.",
  },
  KG: {
    sku: "KG",
    name: "KubeGuard & Kubernetes PodSecurity Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Kubernetes Restricted PSS, hostPath/privileged blocker, OOM resource limit & 100-manifest GitOps scanner.",
    launchUrl: "kubeguard.html",
    repoUrl: "https://youthmy11-ai.github.io/kubeguard.html",
    deliveryHint:
      "Unlocks 100-manifest Helm/Kustomize GitOps directory scanning & hardened spec exports immediately.",
  },
  GG: {
    sku: "GG",
    name: "GraphqlGuard & Query DoS Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline GraphQL AST depth ceiling, alias brute-force blocker, Apollo/Yoga armor & 200-query persisted allowlist kit.",
    launchUrl: "graphqlguard.html",
    repoUrl: "https://youthmy11-ai.github.io/graphqlguard.html",
    deliveryHint:
      "Unlocks 200-operation SHA-256 Persisted Query Allowlist compilation immediately.",
  },
  TG: {
    sku: "TG",
    name: "TerraGuard & Cloud IaC Security Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline CIS Terraform .tf/.tfvars scanner blocking public S3, 0.0.0.0/0 DB ports, IAM *:* & .tfstate secrets.",
    launchUrl: "terraguard.html",
    repoUrl: "https://youthmy11-ai.github.io/terraguard.html",
    deliveryHint:
      "Unlocks 100-module Terraform repository CIS scanning & hardened HCL exports immediately.",
  },
  CW: {
    sku: "CW",
    name: "CertWatch & X.509 TLS Chain Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline ASN.1 DER/PEM certificate decoder, RFC 6125 wildcard SAN matcher, missing-CA & CAA/TLS 1.3 builder.",
    launchUrl: "certwatch.html",
    repoUrl: "https://youthmy11-ai.github.io/certwatch.html",
    deliveryHint:
      "Unlocks 200-certificate directory & Kubernetes tls.crt fleet renewal scanning immediately.",
  },
  GH: {
    sku: "GH",
    name: "GhActionsGuard CI/CD Supply-Chain Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline GitHub Actions pull_request_target Pwn-Request, ${{ github.event.* }} injection & 40-char SHA auditor.",
    launchUrl: "ghactionsguard.html",
    repoUrl: "https://youthmy11-ai.github.io/ghactionsguard.html",
    deliveryHint:
      "Unlocks 100-workflow organization supply-chain scanning & Action Inventory SBOM exports immediately.",
  },
  CF: {
    sku: "CF",
    name: "CostGuard & Cloud FinOps Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline AWS/GCP Cost CSV & Terraform NAT Gateway $0.045/GB tax, gp3, log retention & GPU waste detector.",
    launchUrl: "costguard.html",
    repoUrl: "https://youthmy11-ai.github.io/costguard.html",
    deliveryHint:
      "Unlocks 100-account FinOps portfolio scanning & drop-in S3 VPC Endpoint / AWS Budget HCL patches immediately.",
  },
  SL: {
    sku: "SL",
    name: "SloGuard & SRE Burn-Rate Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Google SRE Multi-Window (14.4x / 6x / 1x) Prometheus alert synthesizer & OpenSLO v1 compiler.",
    launchUrl: "sloguard.html",
    repoUrl: "https://youthmy11-ai.github.io/sloguard.html",
    deliveryHint:
      "Unlocks 100-service microservice fleet SLO compilation & Prometheus rule-group exports immediately.",
  },
  AY: {
    sku: "AY",
    name: "A11yGuard & WCAG 2.2 / EAA Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline W3C 4.5:1 contrast calculator, nearest-AA hex fixer, ARIA scanner & 250-page EU EAA auditor.",
    launchUrl: "a11yguard.html",
    repoUrl: "https://youthmy11-ai.github.io/a11yguard.html",
    deliveryHint:
      "Unlocks 250-page HTML/JSX accessibility directory scanning & VPAT/EAA reports immediately.",
  },
  CT: {
    sku: "CT",
    name: "CurlTest Playwright / k6 / Pytest Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline DevTools Copy-as-cURL compiler generating secret-safe Playwright, Grafana k6 & pytest suites.",
    launchUrl: "curltest.html",
    repoUrl: "https://youthmy11-ai.github.io/curltest.html",
    deliveryHint:
      "Unlocks 100-endpoint cURL collection batch compilation into Playwright, k6 & pytest immediately.",
  },
  RG: {
    sku: "RG",
    name: "RedisGuard & Valkey ACL Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Redis 7 & Valkey redis.conf auditor blocking 0.0.0.0 ransomware exposure, queue eviction & dangerous commands.",
    launchUrl: "redisguard.html",
    repoUrl: "https://youthmy11-ai.github.io/redisguard.html",
    deliveryHint:
      "Unlocks 50-cluster Redis/Valkey fleet security scanning & hardened ACL baseline generation immediately.",
  },
  PG: {
    sku: "PG",
    name: "PgMigrate & Zero-Downtime SQL Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline PostgreSQL .sql migration auditor catching table-locking DDL and auto-rewriting CONCURRENTLY + NOT VALID SQL.",
    launchUrl: "pgmigrate.html",
    repoUrl: "https://youthmy11-ai.github.io/pgmigrate.html",
    deliveryHint:
      "Unlocks 200-migration repository history lock auditing & zero-downtime DDL rewrites immediately.",
  },
  NG: {
    sku: "NG",
    name: "NginxGuard & Reverse-Proxy Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline nginx.conf auditor blocking off-by-slash alias path traversal, open-proxy SSRF, Host spoofing & L7 floods.",
    launchUrl: "nginxguard.html",
    repoUrl: "https://youthmy11-ai.github.io/nginxguard.html",
    deliveryHint:
      "Unlocks 100-vhost Nginx fleet scanning & hardened TLS 1.3 + limit_req_zone exports immediately.",
  },
  OA: {
    sku: "OA",
    name: "OAuthGuard & OAuth 2.1 PKCE Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline OAuth 2.1 / OIDC auditor blocking Implicit token leaks, wildcard redirects & missing PKCE S256.",
    launchUrl: "oauthguard.html",
    repoUrl: "https://youthmy11-ai.github.io/oauthguard.html",
    deliveryHint:
      "Unlocks 100-client SSO / OIDC portfolio auditing & CSPRNG PKCE S256 generation immediately.",
  },
  KP: {
    sku: "KP",
    name: "KafkaPulse & Event-Streaming Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Kafka & Redpanda auditor preventing rebalance storms, acks=1 data loss, idle pods & missing DLQs.",
    launchUrl: "kafkapulse.html",
    repoUrl: "https://youthmy11-ai.github.io/kafkapulse.html",
    deliveryHint:
      "Unlocks 100-topic Kafka/Redpanda cluster scanning & rebalance-safe sizing exports immediately.",
  },
  SH: {
    sku: "SH",
    name: "SshGuard & CIS OpenSSH Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Linux sshd_config auditor blocking PermitRootLogin, password brute-force, lateral tunnels & SHA-1 keys.",
    launchUrl: "sshguard.html",
    repoUrl: "https://youthmy11-ai.github.io/sshguard.html",
    deliveryHint:
      "Unlocks 100-server OpenSSH fleet scanning & Post-Quantum sntrup761x25519 drop-in exports immediately.",
  },
  TF: {
    sku: "TF",
    name: "TypeForge & 4-Schema Compiler Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline JSON-to-Zod (.strict), Pydantic v2, TypeScript & JSON Schema 2020-12 compiler with format inference.",
    launchUrl: "typeforge.html",
    repoUrl: "https://youthmy11-ai.github.io/typeforge.html",
    deliveryHint:
      "Unlocks 200-fixture batch SDK compilation into Zod, Pydantic v2, TypeScript & JSON Schema immediately.",
  },
  OT: {
    sku: "OT",
    name: "OtelGuard & Observability FinOps Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline OpenTelemetry & Prometheus auditor stopping user_id metric bill shock, Collector OOMs & span PII leaks.",
    launchUrl: "otelguard.html",
    repoUrl: "https://youthmy11-ai.github.io/otelguard.html",
    deliveryHint:
      "Unlocks 100-service telemetry fleet scanning & hardened otel-collector-config.yaml exports immediately.",
  },
  MG: {
    sku: "MG",
    name: "McpGuard & MCP Security Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Cursor/Claude/VS Code mcp.json auditor blocking tool-poisoning prompt injection, npx rug-pulls & leaked keys.",
    launchUrl: "mcpguard.html",
    repoUrl: "https://youthmy11-ai.github.io/mcpguard.html",
    deliveryHint:
      "Unlocks 100-config Enterprise MCP Registry scanning & pinned secret-safe mcp.json exports immediately.",
  },
  CH: {
    sku: "CH",
    name: "CacheGuard & CDN Security Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Cloudflare/Next.js/CloudFront Cache-Control auditor preventing Set-Cookie session leaks & Web Cache Deception.",
    launchUrl: "cacheguard.html",
    repoUrl: "https://youthmy11-ai.github.io/cacheguard.html",
    deliveryHint:
      "Unlocks 100-endpoint CDN header scanning & RFC 9111 Cache-Control synthesis immediately.",
  },
  RV: {
    sku: "RV",
    name: "RagGuard & Vector HNSW Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline pgvector/Qdrant/Milvus HNSW RAM calculator (fp32 vs int8 vs binary) & RAG indirect prompt-injection scanner.",
    launchUrl: "ragguard.html",
    repoUrl: "https://youthmy11-ai.github.io/ragguard.html",
    deliveryHint:
      "Unlocks 200-document RAG corpus security scanning & quantized pgvector HNSW DDL exports immediately.",
  },
  BG: {
    sku: "BG",
    name: "BillingGuard & Stripe Webhook Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Stripe/Paddle/Lemon Squeezy auditor blocking spoofed webhooks, retry double-charges & 19.99*100 float-cent bugs.",
    launchUrl: "billingguard.html",
    repoUrl: "https://youthmy11-ai.github.io/billingguard.html",
    deliveryHint:
      "Unlocks 40-file repository payment/webhook auditing & PostgreSQL idempotent ledger exports immediately.",
  },
  PQ: {
    sku: "PQ",
    name: "ParquetGuard & Warehouse FinOps Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline ClickHouse/DuckDB/BigQuery/Snowflake auditor eliminating SELECT * scan taxes & small-file partition crashes.",
    launchUrl: "parquetguard.html",
    repoUrl: "https://youthmy11-ai.github.io/parquetguard.html",
    deliveryHint:
      "Unlocks 100-model dbt/SQL warehouse scanning & ZSTD(3) MergeTree DDL exports immediately.",
  },
  CR: {
    sku: "CR",
    name: "CorsGuard & Cross-Origin Security Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Express/Next.js/FastAPI/Nginx CORS auditor blocking credential reflection, .endsWith() bypasses & Vary poisoning.",
    launchUrl: "corsguard.html",
    repoUrl: "https://youthmy11-ai.github.io/corsguard.html",
    deliveryHint:
      "Unlocks 100-route repository CORS security scanning & exact-Set middleware exports immediately.",
  },
  PK: {
    sku: "PK",
    name: "PasskeyGuard & WebAuthn / FIDO2 Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline WebAuthn L3 / Passkey auditor blocking expectedOrigin reflection, challenge replay & Windows Hello RS256 bugs.",
    launchUrl: "passkeyguard.html",
    repoUrl: "https://youthmy11-ai.github.io/passkeyguard.html",
    deliveryHint:
      "Unlocks 50-service Passkey ceremony scanning & atomic Redis getDel WebAuthn blueprints immediately.",
  },
  GP: {
    sku: "GP",
    name: "GrpcGuard & Protobuf Wire-Safety Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline .proto & gRPC auditor blocking wire-corrupting field-tag reuse, insecure channels, reflection & OOM frames.",
    launchUrl: "grpcguard.html",
    repoUrl: "https://youthmy11-ai.github.io/grpcguard.html",
    deliveryHint:
      "Unlocks 100-proto repository wire-safety scanning & mTLS deadline interceptor exports immediately.",
  },
  SF: {
    sku: "SF",
    name: "SsrfGuard & Outbound URL Security Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline webhook & AI URL-fetcher auditor blocking TOCTOU DNS rebinding, [::ffff:127.0.0.1] bypasses, Cloud IMDS & 302 pivots.",
    launchUrl: "ssrfguard.html",
    repoUrl: "https://youthmy11-ai.github.io/ssrfguard.html",
    deliveryHint:
      "Unlocks 50-endpoint repository SSRF scanning & socket-pinned undici/httpx dispatcher exports immediately.",
  },
  QG: {
    sku: "QG",
    name: "QueueGuard & Worker Reliability Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline BullMQ/Celery/Sidekiq/SQS auditor blocking lockDuration < p99 duplicate charges, early-ack OOM loss & DLQ erasure.",
    launchUrl: "queueguard.html",
    repoUrl: "https://youthmy11-ai.github.io/queueguard.html",
    deliveryHint:
      "Unlocks 50-queue repository worker scanning & 3x-p99 DLQ-safe worker blueprints immediately.",
  },
  KM: {
    sku: "KM",
    name: "KmsGuard & Envelope-Encryption Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline AWS KMS/Vault & AEAD auditor blocking static AES-GCM nonce reuse, missing setAuthTag & missing tenant EncryptionContext AAD.",
    launchUrl: "kmsguard.html",
    repoUrl: "https://youthmy11-ai.github.io/kmsguard.html",
    deliveryHint:
      "Unlocks 50-file repository KMS/AEAD scanning & CSPRNG envelope encryption blueprints immediately.",
  },
  HM: {
    sku: "HM",
    name: "HelmGuard & ArgoCD GitOps Security Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Helm Chart & ArgoCD auditor blocking unquoted .Values YAML injection, plaintext values.yaml secrets & auto-prune cluster wipes.",
    launchUrl: "helmguard.html",
    repoUrl: "https://youthmy11-ai.github.io/helmguard.html",
    deliveryHint:
      "Unlocks 100-chart GitOps repository scanning & sha256 AppProject blueprints immediately.",
  },
  SM: {
    sku: "SM",
    name: "SamlGuard & Enterprise SAML 2.0 SSO Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Okta/Entra/Google SAML 2.0 SP auditor blocking XML Signature Wrapping (XSW), XXE, NameID comment truncation & replay.",
    launchUrl: "samlguard.html",
    repoUrl: "https://youthmy11-ai.github.io/samlguard.html",
    deliveryHint:
      "Unlocks 50-tenant SAML SSO repository scanning & dual-signed SP blueprints immediately.",
  },
  PB: {
    sku: "PB",
    name: "PoolGuard & PgBouncer / Prisma Pool Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline PgBouncer/Supavisor/Prisma pool auditor blocking max_connections exhaustion, 42P05 prepared-statement crashes & idle-tx locks.",
    launchUrl: "poolguard.html",
    repoUrl: "https://youthmy11-ai.github.io/poolguard.html",
    deliveryHint:
      "Unlocks 50-service database pool fleet scanning & tuned transaction-mode pgbouncer.ini exports immediately.",
  },
  RL: {
    sku: "RL",
    name: "RlsGuard & Supabase / Postgres RLS Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Supabase/PostgreSQL RLS auditor blocking exposed public tables, client SERVICE_ROLE leaks, user_metadata admin escalation & slow auth.uid() scans.",
    launchUrl: "rlsguard.html",
    repoUrl: "https://youthmy11-ai.github.io/rlsguard.html",
    deliveryHint:
      "Unlocks 100-migration repository RLS scanning & InitPlan-cached policy blueprints immediately.",
  },
  EG: {
    sku: "EG",
    name: "EdgeGuard & Next.js / Workers Security Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Next.js Edge Middleware (CVE-2025-29927) & Cloudflare Workers auditor blocking subrequest auth bypasses, atob() JWT decodes & wrangler.toml secrets.",
    launchUrl: "edgeguard.html",
    repoUrl: "https://youthmy11-ai.github.io/edgeguard.html",
    deliveryHint:
      "Unlocks 100-project Edge/Workers repository scanning & WebCrypto jose.jwtVerify blueprints immediately.",
  },
  LG: {
    sku: "LG",
    name: "LlmGuard & AI Agent Security Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline OpenAI/Anthropic/Vercel AI SDK auditor blocking Denial-of-Wallet missing max_tokens, system-prompt user interpolation & tool-call eval() RCE.",
    launchUrl: "llmguard.html",
    repoUrl: "https://youthmy11-ai.github.io/llmguard.html",
    deliveryHint:
      "Unlocks 100-file AI Agent repository scanning & bounded Zod tool-schema blueprints immediately.",
  },
  DP: {
    sku: "DP",
    name: "DepGuard & Supply-Chain Security Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline npm/pnpm/PyPI supply-chain auditor blocking postinstall credential stealers, --extra-index-url dependency confusion & unfrozen CI installs.",
    launchUrl: "depguard.html",
    repoUrl: "https://youthmy11-ai.github.io/depguard.html",
    deliveryHint:
      "Unlocks 100-manifest monorepo supply-chain scanning & hardened .npmrc / frozen-lockfile blueprints immediately.",
  },
  WS: {
    sku: "WS",
    name: "WsGuard & WebSocket Security Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline WebSocket / Socket.IO auditor blocking Cross-Site WebSocket Hijacking (CSWSH), ?token= query leaks, unbounded maxPayload OOM bombs & room spoofing.",
    launchUrl: "wsguard.html",
    repoUrl: "https://youthmy11-ai.github.io/wsguard.html",
    deliveryHint:
      "Unlocks 100-file WebSocket repository scanning & strict Origin-allowlisted wss:// blueprints immediately.",
  },
  IM: {
    sku: "IM",
    name: "IamGuard & Cloud IAM / OIDC Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline AWS IAM & GitHub Actions OIDC trust auditor blocking missing :sub repo claims, iam:PassRole privilege escalation & Action:'*' wildcards.",
    launchUrl: "iamguard.html",
    repoUrl: "https://youthmy11-ai.github.io/iamguard.html",
    deliveryHint:
      "Unlocks 100-file IAM / Terraform repository scanning & pinned OIDC :sub blueprints immediately.",
  },
  UP: {
    sku: "UP",
    name: "UploadGuard & File-Upload Security Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Multer/FastAPI/S3 upload auditor blocking originalname ../../ traversal, MIME header spoofing, inline SVG Stored XSS & Zip-Slip.",
    launchUrl: "uploadguard.html",
    repoUrl: "https://youthmy11-ai.github.io/uploadguard.html",
    deliveryHint:
      "Unlocks 100-file Upload repository scanning & magic-byte S3 attachment blueprints immediately.",
  },
  CS: {
    sku: "CS",
    name: "CsrfGuard & Session Cookie / Origin Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Express/Next.js/FastAPI session auditor blocking SameSite=None CSRF, wildcard *.vercel.app Server Actions, GET mutations & missing __Host-.",
    launchUrl: "csrfguard.html",
    repoUrl: "https://youthmy11-ai.github.io/csrfguard.html",
    deliveryHint:
      "Unlocks 100-file Session & CSRF scanning & __Host- cookie blueprints immediately.",
  },
  NS: {
    sku: "NS",
    name: "NosqlGuard & MongoDB / Mongoose Security Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline MongoDB/Mongoose/Motor auditor blocking { $ne: null } auth bypasses, $where JS RCE, unescaped $regex COLLSCANs & req.body mass assignment.",
    launchUrl: "nosqlguard.html",
    repoUrl: "https://youthmy11-ai.github.io/nosqlguard.html",
    deliveryHint:
      "Unlocks 100-file MongoDB / NoSQL repository scanning & sanitizeFilter Zod blueprints immediately.",
  },
  RT: {
    sku: "RT",
    name: "RateLimitGuard & API Token-Bucket / OTP Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Express/Next.js/Redis rate-limit auditor blocking trust proxy / X-Forwarded-For IP spoofing, MemoryStore pod bypasses & IP-only OTP brute force.",
    launchUrl: "ratelimitguard.html",
    repoUrl: "https://youthmy11-ai.github.io/ratelimitguard.html",
    deliveryHint:
      "Unlocks 100-file API Rate-Limit repository scanning & Redis draft-7 composite OTP blueprints immediately.",
  },
  DS: {
    sku: "DS",
    name: "DeserializeGuard & Pickle / PyYAML / __proto__ Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Python/PyTorch/JS/Java auditor blocking pickle.loads / unguarded torch.load RCE, yaml.load missing SafeLoader, __proto__ pollution & ObjectInputStream.",
    launchUrl: "deserializeguard.html",
    repoUrl: "https://youthmy11-ai.github.io/deserializeguard.html",
    deliveryHint:
      "Unlocks 100-file Deserialization repository scanning & safetensors / SafeLoader blueprints immediately.",
  },
  XX: {
    sku: "XX",
    name: "XxeGuard & XML / SOAP / XPath Security Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Python lxml/ElementTree, Java & PHP XML auditor blocking XXE /etc/passwd & IMDS leaks, Billion-Laughs OOM, XSLT RCE & XPath injection.",
    launchUrl: "xxeguard.html",
    repoUrl: "https://youthmy11-ai.github.io/xxeguard.html",
    deliveryHint:
      "Unlocks 100-file XML / SOAP repository scanning & defusedxml / parameterized XPath blueprints immediately.",
  },
  ST: {
    sku: "ST",
    name: "SstiGuard & Jinja2 / EJS Template Security Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Flask/Jinja2, Express EJS, Nunjucks & Handlebars auditor blocking render_template_string SSTI RCE, __subclasses__ escapes & CVE-2022-29078.",
    launchUrl: "sstiguard.html",
    repoUrl: "https://youthmy11-ai.github.io/sstiguard.html",
    deliveryHint:
      "Unlocks 100-file Template Security repository scanning & ImmutableSandboxedEnvironment blueprints immediately.",
  },
  RD: {
    sku: "RD",
    name: "RedirectGuard & Open-Redirect / Host-Poisoning Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Express, Next.js & OAuth redirect auditor blocking open-redirect token leaks, //evil.com bypasses, X-Forwarded-Host reset poisoning & javascript: XSS.",
    launchUrl: "redirectguard.html",
    repoUrl: "https://youthmy11-ai.github.io/redirectguard.html",
    deliveryHint:
      "Unlocks 100-file Auth Redirect repository scanning & pinned APP_ORIGIN validator blueprints immediately.",
  },
  CM: {
    sku: "CM",
    name: "CmdGuard & OS Command / Argument-Flag Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Python subprocess & Node child_process auditor blocking shell=True / execSync RCE, git --upload-pack flag injection, LD_PRELOAD hijacks & hangs.",
    launchUrl: "cmdguard.html",
    repoUrl: "https://youthmy11-ai.github.io/cmdguard.html",
    deliveryHint:
      "Unlocks 100-file Subprocess Security repository scanning & '--' argument-array blueprints immediately.",
  },
  CV: {
    sku: "CV",
    name: "CsvGuard & Spreadsheet Formula-Injection Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline SaaS admin & billing CSV auditor blocking =CMD Excel DDE / IMPORTXML exfiltration, .join(',') corruption, findMany() OOMs & password_hash leaks.",
    launchUrl: "csvguard.html",
    repoUrl: "https://youthmy11-ai.github.io/csvguard.html",
    deliveryHint:
      "Unlocks 100-file CSV Export repository scanning & streaming RFC-4180 QUOTE_ALL blueprints immediately.",
  },
  SQ: {
    sku: "SQ",
    name: "SqliGuard & ORM Raw-Query SQLi / DB Role Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Prisma/SQLAlchemy/Knex/Drizzle auditor blocking $queryRawUnsafe / text() SQLi, dynamic ORDER BY blind extraction, LIKE DoS & postgres superuser roles.",
    launchUrl: "sqliguard.html",
    repoUrl: "https://youthmy11-ai.github.io/sqliguard.html",
    deliveryHint:
      "Unlocks 100-file ORM / SQLi repository scanning & tagged $queryRaw / allowlisted ORDER BY blueprints immediately.",
  },
  AB: {
    sku: "AB",
    name: "AbacGuard & OWASP API1 BOLA / Multi-Tenant Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline multi-tenant Express/Next.js/FastAPI/Prisma auditor blocking OWASP API1 BOLA / IDOR, x-tenant-id spoofing, req.body.isAdmin escalation & sequential IDs.",
    launchUrl: "abacguard.html",
    repoUrl: "https://youthmy11-ai.github.io/abacguard.html",
    deliveryHint:
      "Unlocks 100-file Multi-Tenant BOLA / ABAC repository scanning & composite session.orgId blueprints immediately.",
  },
  DM: {
    sku: "DM",
    name: "DomGuard & Client-Side DOM XSS / postMessage Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline React/Vue/Svelte/JS auditor blocking dangerouslySetInnerHTML / innerHTML DOM XSS, wildcard postMessage('*') leaks, javascript: href sinks & tabnabbing.",
    launchUrl: "domguard.html",
    repoUrl: "https://youthmy11-ai.github.io/domguard.html",
    deliveryHint:
      "Unlocks 100-file Frontend DOM XSS / postMessage scanning & W3C Trusted Types blueprints immediately.",
  },
  CY: {
    sku: "CY",
    name: "CryptoGuard & CSPRNG / Timing-Safe HMAC / AES-GCM Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Node.js/Python/Go/Rust auditor blocking Math.random() predictable OTPs, non-constant-time === HMAC timing attacks, MD5/AES-ECB & static zero IVs.",
    launchUrl: "cryptoguard.html",
    repoUrl: "https://youthmy11-ai.github.io/cryptoguard.html",
    deliveryHint:
      "Unlocks 100-file OWASP A02 Cryptographic Security scanning & CSPRNG + AES-256-GCM blueprints immediately.",
  },
  RC: {
    sku: "RC",
    name: "RaceGuard & TOCTOU Double-Spend / Coupon-Race Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline FinTech/SaaS concurrency auditor blocking HTTP/2 single-packet balance double-spends, non-atomic coupon claims, unguarded payouts & lost updates.",
    launchUrl: "raceguard.html",
    repoUrl: "https://youthmy11-ai.github.io/raceguard.html",
    deliveryHint:
      "Unlocks 100-file FinTech Concurrency scanning & atomic CAS + idempotency blueprints immediately.",
  },
  BP: {
    sku: "BP",
    name: "BoplaGuard & OWASP API3 Mass-Assignment / DTO Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Prisma/TypeORM/FastAPI/Express auditor blocking unfiltered data: req.body mass assignment, full user entity passwordHash leaks & .passthrough() schemas.",
    launchUrl: "boplaguard.html",
    repoUrl: "https://youthmy11-ai.github.io/boplaguard.html",
    deliveryHint:
      "Unlocks 100-file OWASP API3 BOPLA scanning & Zod .strict() + PUBLIC_USER_SELECT blueprints immediately.",
  },
  PT: {
    sku: "PT",
    name: "PathGuard & CWE-22 Path Traversal / Symlink Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Node.js/Python file-download auditor blocking path.join LFI, Python pathlib slash root-resets, startsWith sibling bypasses & symlink escapes.",
    launchUrl: "pathguard.html",
    repoUrl: "https://youthmy11-ai.github.io/pathguard.html",
    deliveryHint:
      "Unlocks 100-file CWE-22 File Containment scanning & fs.realpath + path.sep blueprints immediately.",
  },
  DO: {
    sku: "DO",
    name: "DosGuard & OWASP API4 Payload OOM / Zlib / Pixel-Bomb Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Express/Fastify/Sharp/Python auditor blocking 100MB JSON body OOMs, unclamped ?limit= pagination, unbounded zlib bombs & 65000x65000 pixel floods.",
    launchUrl: "dosguard.html",
    repoUrl: "https://youthmy11-ai.github.io/dosguard.html",
    deliveryHint:
      "Unlocks 100-file OWASP API4 Resource Exhaustion scanning & 256KB/16MP bounded blueprints immediately.",
  },
  ZP: {
    sku: "ZP",
    name: "ZipGuard & Zip-Slip / Tar Symlink / Archive Bomb Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Python/Node.js archive auditor blocking extractall() Zip-Slip RCE, two-stage tar/zip symlink escapes & 42.zip uncompressed quota bombs.",
    launchUrl: "zipguard.html",
    repoUrl: "https://youthmy11-ai.github.io/zipguard.html",
    deliveryHint:
      "Unlocks 100-file Archive Security scanning & streaming S_IFLNK + 128MB quota blueprints immediately.",
  },
  LF: {
    sku: "LF",
    name: "LogGuard & OWASP A09 Log-Forging / ANSI / Secret-Leak Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Node.js/Python logging & error auditor blocking CWE-117 CRLF log forging, CWE-532 req.headers Bearer/password leaks, ANSI escapes & err.stack exposure.",
    launchUrl: "logguard.html",
    repoUrl: "https://youthmy11-ai.github.io/logguard.html",
    deliveryHint:
      "Unlocks 100-file OWASP A09 Security Logging scanning & Pino redact + ANSI scrubber blueprints immediately.",
  },
  BF: {
    sku: "BF",
    name: "BflaGuard & OWASP API5 Admin-Route BFLA / Actuator Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Express/Next.js/FastAPI/Go auditor blocking unguarded /api/admin routes, X-HTTP-Method-Override verb smuggling, /actuator/heapdump & unguarded DELETEs.",
    launchUrl: "bflaguard.html",
    repoUrl: "https://youthmy11-ai.github.io/bflaguard.html",
    deliveryHint:
      "Unlocks 100-file OWASP API5 BFLA scanning & default-deny admin router blueprints immediately.",
  },
  AT: {
    sku: "AT",
    name: "ApiTrustGuard & OWASP API10 Upstream TLS / Timeout / Schema Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Node.js/Python outbound API auditor blocking rejectUnauthorized:false MITM, missing AbortSignal timeouts, 302 redirect Bearer leaks & unvalidated JSON.",
    launchUrl: "apitrustguard.html",
    repoUrl: "https://youthmy11-ai.github.io/apitrustguard.html",
    deliveryHint:
      "Unlocks 100-file OWASP API10 Upstream Trust scanning & 5s timeout + Zod contract blueprints immediately.",
  },
  TK: {
    sku: "TK",
    name: "TakeoverGuard & Subdomain Takeover / Custom-Domain Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline BIND/Route53 & SaaS custom-domain auditor blocking dangling S3/GitHub/Azure CNAME takeovers, unverified Host activation & unlocked NS delegations.",
    launchUrl: "takeoverguard.html",
    repoUrl: "https://youthmy11-ai.github.io/takeoverguard.html",
    deliveryHint:
      "Unlocks 100-file Subdomain Takeover scanning & HMAC TXT challenge blueprints immediately.",
  },
  MF: {
    sku: "MF",
    name: "MfaGuard & RFC 6238 TOTP Replay / Pre-MFA Session Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline 2FA/TOTP auditor blocking pre-MFA full-session bypasses, RFC 6238 §5.2 TOTP replays, plaintext backup codes & excessive window drift.",
    launchUrl: "mfaguard.html",
    repoUrl: "https://youthmy11-ai.github.io/mfaguard.html",
    deliveryHint:
      "Unlocks 100-file MFA & TOTP Security scanning & Redis step-lock + hashed backup blueprints immediately.",
  },
  CJ: {
    sku: "CJ",
    name: "ClickjackGuard & UI-Redressing / Iframe Sandbox-Escape Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline React/Next.js/Express/Nginx framing auditor blocking allow-scripts+allow-same-origin iframe sandbox escapes, deprecated ALLOW-FROM & wildcard capability grants.",
    launchUrl: "clickjackguard.html",
    repoUrl: "https://youthmy11-ai.github.io/clickjackguard.html",
    deliveryHint:
      "Unlocks 100-file Clickjacking & Iframe Sandbox scanning & frame-ancestors 'none' blueprints immediately.",
  },
  LD: {
    sku: "LD",
    name: "LdapGuard & Active Directory / OpenLDAP Filter-Injection Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Python ldap3, Node.js ldapjs & Java AD auditor blocking CWE-90 LDAP filter injection, RFC 4513 §5.1.2 empty-password binds & cleartext ldap://.",
    launchUrl: "ldapguard.html",
    repoUrl: "https://youthmy11-ai.github.io/ldapguard.html",
    deliveryHint:
      "Unlocks 100-file Active Directory / LDAP Security scanning & LDAPS + escape_filter_chars blueprints immediately.",
  },
  SG: {
    sku: "SG",
    name: "SmuggleGuard & HTTP Request Smuggling (CL.TE / H2.CL) Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Nginx/Envoy/ALB & Node.js framing auditor blocking CWE-444 CL.TE / H2.CL Request Smuggling, proxy_http_version 1.0 downgrades & insecureHTTPParser.",
    launchUrl: "smuggleguard.html",
    repoUrl: "https://youthmy11-ai.github.io/smuggleguard.html",
    deliveryHint:
      "Unlocks 100-file HTTP Request Smuggling scanning & RFC 9112 §6.3 framing blueprints immediately.",
  },
  EM: {
    sku: "EM",
    name: "SmtpGuard & SMTP Header-Injection (CWE-93) / Mailer Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Nodemailer/SendGrid/SES/smtplib auditor blocking CWE-93 CRLF Bcc header injection, req.body.to array spam bombs & reset-token click tracking.",
    launchUrl: "smtpguard.html",
    repoUrl: "https://youthmy11-ai.github.io/smtpguard.html",
    deliveryHint:
      "Unlocks 100-file Transactional Mailer scanning & SMTPS :465 + scalar-recipient blueprints immediately.",
  },
  WC: {
    sku: "WC",
    name: "Web3Guard & EIP-712 Signature-Replay / ecrecover(0) / SIWE Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Solidity & viem/ethers signature auditor blocking raw ecrecover(0) bypasses, cross-chain EIP-712 domain replays & unpinned EIP-4361 SIWE nonces.",
    launchUrl: "web3guard.html",
    repoUrl: "https://youthmy11-ai.github.io/web3guard.html",
    deliveryHint:
      "Unlocks 100-file Solidity & EIP-712 / SIWE scanning & OpenZeppelin ECDSA blueprints immediately.",
  },
  AD: {
    sku: "AD",
    name: "AndroidGuard & OWASP MASVS AndroidManifest / WebView / App-Links Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline AndroidManifest.xml & Kotlin WebView auditor blocking unprotected exported Activities, addJavascriptInterface bridges & unverified deep links.",
    launchUrl: "androidguard.html",
    repoUrl: "https://youthmy11-ai.github.io/androidguard.html",
    deliveryHint:
      "Unlocks 100-file Android MASVS scanning & autoVerify HTTPS App-Link blueprints immediately.",
  },
  IO: {
    sku: "IO",
    name: "IosGuard & OWASP MASVS Info.plist ATS / Keychain / WKWebView Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline iOS Info.plist, AASA & Swift WKWebView auditor blocking NSAllowsArbitraryLoads ATS bypasses, UserDefaults token storage & unpinned JS bridges.",
    launchUrl: "iosguard.html",
    repoUrl: "https://youthmy11-ai.github.io/iosguard.html",
    deliveryHint:
      "Unlocks 100-file iOS MASVS scanning & Enclave Keychain + pinned WKWebView blueprints immediately.",
  },
  FN: {
    sku: "FN",
    name: "LambdaGuard & Serverless Event-Injection / Warm-/tmp / DoW Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline AWS Lambda & Cloud Run SAM/Serverless auditor blocking S3/SQS event shell injection, warm /tmp cross-tenant leaks, wildcard IAM & DoW timeouts.",
    launchUrl: "lambdaguard.html",
    repoUrl: "https://youthmy11-ai.github.io/lambdaguard.html",
    deliveryHint:
      "Unlocks 100-file Serverless SAM/YAML/handler scanning & ephemeral mkdtempSync blueprints immediately.",
  },
  VA: {
    sku: "VA",
    name: "VaultGuard & HashiCorp Vault / Secrets Manager / ExternalSecrets Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline HashiCorp Vault HCL & Kubernetes ExternalSecrets auditor blocking tls_disable=1, wildcard secret/* sudo policies, static hvs. tokens & unscoped ClusterSecretStores.",
    launchUrl: "vaultguard.html",
    repoUrl: "https://youthmy11-ai.github.io/vaultguard.html",
    deliveryHint:
      "Unlocks 100-file Vault HCL & ExternalSecrets scanning & bounded Workload Identity blueprints immediately.",
  },
  NX: {
    sku: "NX",
    name: "NextGuard & Next.js / React 19 Server-Actions AuthZ / NEXT_PUBLIC Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Next.js App Router & React 19 'use server' auditor blocking unauthenticated Server Action POST mutations, NEXT_PUBLIC_* secret leaks & wildcard /_next/image SSRF.",
    launchUrl: "nextguard.html",
    repoUrl: "https://youthmy11-ai.github.io/nextguard.html",
    deliveryHint:
      "Unlocks 100-file Next.js App Router scanning & DAL verifySession() + server-only blueprints immediately.",
  },
  EL: {
    sku: "EL",
    name: "ElasticGuard & Elasticsearch / OpenSearch X-Pack / Painless / OOM Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline elasticsearch.yml, opensearch.yml & Search DSL auditor blocking 0.0.0.0:9200 ransomware wipes, Painless script.source injection & max_result_window JVM OOMs.",
    launchUrl: "elasticguard.html",
    repoUrl: "https://youthmy11-ai.github.io/elasticguard.html",
    deliveryHint:
      "Unlocks 100-file Elastic/OpenSearch scanning & parameterized Painless + PIT blueprints immediately.",
  },
  SB: {
    sku: "SB",
    name: "SbomGuard & CycloneDX / SLSA v1.0 Provenance / Cosign / EU CRA Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline CycloneDX 1.6 / SPDX 2.3 SBOM, VEX & Sigstore cosign auditor blocking broken MD5/SHA-1 digests, --insecure-ignore-tlog bypasses & unpinned PURLs.",
    launchUrl: "sbomguard.html",
    repoUrl: "https://youthmy11-ai.github.io/sbomguard.html",
    deliveryHint:
      "Unlocks 100-file SBOM & SLSA v1.0 Provenance scanning & EU CRA / EO 14028 blueprints immediately.",
  },
  KT: {
    sku: "KT",
    name: "KubeRbacGuard & Kubernetes RBAC cluster-admin / Escalation Verbs / Webhook Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Kubernetes ClusterRoleBinding, escalation verb (escalate/bind/impersonate/pods/exec), automounted SA token & admission webhook failurePolicy: Ignore auditor.",
    launchUrl: "kuberbacguard.html",
    repoUrl: "https://youthmy11-ai.github.io/kuberbacguard.html",
    deliveryHint:
      "Unlocks 100-file CIS Kubernetes RBAC & Admission Webhook scanning & namespace Role blueprints immediately.",
  },
  TR: {
    sku: "TR",
    name: "TrpcGuard & tRPC v11 publicProcedure AuthZ / Zod Schema / Batch-DoS Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline tRPC v11 router & HTTP adapter auditor blocking unauthenticated publicProcedure.mutation() calls, z.any() mass assignment, ?batch=1 amplification DoS & stack leaks.",
    launchUrl: "trpcguard.html",
    repoUrl: "https://youthmy11-ai.github.io/trpcguard.html",
    deliveryHint:
      "Unlocks 100-file tRPC v11 router scanning & protectedProcedure + strict Zod blueprints immediately.",
  },
  CD: {
    sku: "CD",
    name: "CaddyGuard & Caddy v2 / Traefik Admin API / trusted_proxies / TLS Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Caddyfile & Traefik v3 auditor blocking exposed 0.0.0.0:2019 Admin APIs, trusted_proxies 0.0.0.0/0 forward_auth spoofing, tls_insecure_skip_verify & browse leaks.",
    launchUrl: "caddyguard.html",
    repoUrl: "https://youthmy11-ai.github.io/caddyguard.html",
    deliveryHint:
      "Unlocks 100-file Caddy v2 & Traefik v3 proxy scanning & zero-trust mTLS blueprints immediately.",
  },
  PR: {
    sku: "PR",
    name: "PrismaGuard & Prisma / Drizzle onDelete: Cascade / Float Money / FK Index Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline schema.prisma & CI deploy auditor blocking --accept-data-loss table drops, onDelete: Cascade ledger wipes, IEEE-754 Float money drift & unindexed PostgreSQL FKs.",
    launchUrl: "prismaguard.html",
    repoUrl: "https://youthmy11-ai.github.io/prismaguard.html",
    deliveryHint:
      "Unlocks 100-file Prisma/Drizzle schema scanning & Restrict ledger + BigInt blueprints immediately.",
  },
  TM: {
    sku: "TM",
    name: "TemporalGuard & Temporal.io Workflow Determinism / Retry-DoW / PayloadCodec Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Temporal.io workflow auditor blocking replay-breaking Math.random()/fetch() calls, unbounded proxyActivities retry DoW, plaintext Event History secrets & missing continueAsNew.",
    launchUrl: "temporalguard.html",
    repoUrl: "https://youthmy11-ai.github.io/temporalguard.html",
    deliveryHint:
      "Unlocks 100-file Temporal.io workflow scanning & PayloadCodec + bounded retry blueprints immediately.",
  },
  CK: {
    sku: "CK",
    name: "ClickHouseGuard & ClickHouse / StarRocks url() SSRF / SQLi / Mutation Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline ClickHouse & StarRocks auditor blocking url()/file()/jdbc() SSRF table functions, interpolated SQLi, MergeTree ALTER UPDATE mutation bombs & max_memory_usage=0 OOMs.",
    launchUrl: "clickhouseguard.html",
    repoUrl: "https://youthmy11-ai.github.io/clickhouseguard.html",
    deliveryHint:
      "Unlocks 100-file ClickHouse OLAP scanning & typed {param:Type} + ReplacingMergeTree blueprints immediately.",
  },
  FA: {
    sku: "FA",
    name: "FastApiGuard & FastAPI / Pydantic v2 uvloop Freeze / Open /docs / DTO Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Python FastAPI & Pydantic v2 auditor blocking exposed /docs & debug=True, sync requests/time.sleep uvloop freezes, missing response_model ORM leaks & extra='allow'.",
    launchUrl: "fastapiguard.html",
    repoUrl: "https://youthmy11-ai.github.io/fastapiguard.html",
    deliveryHint:
      "Unlocks 100-file FastAPI router scanning & async httpx + response_model DTO blueprints immediately.",
  },
  CN: {
    sku: "CN",
    name: "CloudRunGuard & Google Cloud Run allUsers IAM / Compute SA / maxScale Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Google Cloud Run Knative YAML & gcloud deploy auditor blocking --allow-unauthenticated allUsers exposure, default -compute@ SAs, missing maxScale DoW & plaintext env secrets.",
    launchUrl: "cloudrunguard.html",
    repoUrl: "https://youthmy11-ai.github.io/cloudrunguard.html",
    deliveryHint:
      "Unlocks 100-file Google Cloud Run scanning & Secret Manager + internal ingress blueprints immediately.",
  },
  DN: {
    sku: "DN",
    name: "DenoGuard & Deno 2 / Supabase Edge Functions Sandbox / verify_jwt Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Deno 2 & Supabase Edge Functions auditor blocking -A / --allow-all sandbox bypasses, verify_jwt=false unauthenticated endpoints, SUPABASE_SERVICE_ROLE_KEY wildcard CORS & floating imports.",
    launchUrl: "denoguard.html",
    repoUrl: "https://youthmy11-ai.github.io/denoguard.html",
    deliveryHint:
      "Unlocks 100-file Deno & Supabase Edge Functions scanning & Zero-Trust RLS blueprints immediately.",
  },
  SW: {
    sku: "SW",
    name: "SnowflakeGuard & Snowflake ACCOUNTADMIN RBAC / SQLi / FinOps Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Snowflake Data Cloud auditor blocking ACCOUNTADMIN grants & EXECUTE AS OWNER escalation, EXECUTE IMMEDIATE SQLi, AUTO_SUSPEND=0 credit burn & wildcard egress.",
    launchUrl: "snowflakeguard.html",
    repoUrl: "https://youthmy11-ai.github.io/snowflakeguard.html",
    deliveryHint:
      "Unlocks 100-file Snowflake DDL/dbt scanning & Resource Monitor + RSA Service User blueprints immediately.",
  },
  PW: {
    sku: "PW",
    name: "PlaywrightGuard & Playwright / Puppeteer Sandbox / PDF SSRF Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Playwright & Puppeteer auditor blocking --no-sandbox container escapes, page.goto() IMDS/file:// PDF SSRF, ignoreHTTPSErrors TLS MITM & storageState cookie leaks.",
    launchUrl: "playwrightguard.html",
    repoUrl: "https://youthmy11-ai.github.io/playwrightguard.html",
    deliveryHint:
      "Unlocks 100-file Playwright/Puppeteer worker scanning & context.route SSRF firewall blueprints immediately.",
  },
  AF: {
    sku: "AF",
    name: "AirflowGuard & Apache Airflow BashOperator RCE / Variable DoS / XCom Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Apache Airflow, Composer & MWAA auditor blocking BashOperator Jinja dag_run.conf RCE, expose_config=True, top-level Variable.get() DB DoS & plaintext XCom secrets.",
    launchUrl: "airflowguard.html",
    repoUrl: "https://youthmy11-ai.github.io/airflowguard.html",
    deliveryHint:
      "Unlocks 100-file Airflow DAG scanning & env-isolated BashOperator + Secrets Backend blueprints immediately.",
  },
  MQ: {
    sku: "MQ",
    name: "RabbitGuard & RabbitMQ / AMQP noAck Loss / Prefetch OOM / DLX Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline RabbitMQ, AMQP 0-9-1 & NATS auditor blocking remote guest:guest logins, noAck:true silent message loss, missing prefetch() pod OOMs & missing Quorum DLX.",
    launchUrl: "rabbitguard.html",
    repoUrl: "https://youthmy11-ai.github.io/rabbitguard.html",
    deliveryHint:
      "Unlocks 100-file RabbitMQ/AMQP consumer scanning & Zero-Data-Loss Quorum DLX blueprints immediately.",
  },
  N8: {
    sku: "N8",
    name: "N8nGuard & n8n / AI Workflow Webhook Auth / Command RCE / $env Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline n8n & AI automation workflow JSON auditor blocking authentication:'none' webhooks, executeCommand $json shell RCE, hardcoded JSON tokens & $env leaks.",
    launchUrl: "n8nguard.html",
    repoUrl: "https://youthmy11-ai.github.io/n8nguard.html",
    deliveryHint:
      "Unlocks 100-file n8n workflow JSON scanning & encrypted credential + env-locked blueprints immediately.",
  },
  VT: {
    sku: "VT",
    name: "ViteGuard & Vite / Rollup / Webpack server.fs / process.env / Sourcemap Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Vite 6, Rollup & Webpack bundler auditor blocking /@fs/ local file reads, define['process.env'] & VITE_*_SECRET bundle leaks, public sourcemaps & insecure proxies.",
    launchUrl: "viteguard.html",
    repoUrl: "https://youthmy11-ai.github.io/viteguard.html",
    deliveryHint:
      "Unlocks 100-file Vite/Webpack monorepo scanning & hidden sourcemap + scoped VITE_PUBLIC_ blueprints immediately.",
  },
  ML: {
    sku: "ML",
    name: "MlflowGuard & MLflow / HuggingFace / PyTorch SafeTensors / Pickle RCE Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline MLflow, HuggingFace, PyTorch & Ray auditor blocking trust_remote_code=True, torch.load pickle RCE, unauthenticated 0.0.0.0 tracking servers & log_param secret leaks.",
    launchUrl: "mlflowguard.html",
    repoUrl: "https://youthmy11-ai.github.io/mlflowguard.html",
    deliveryHint:
      "Unlocks 100-file MLOps repository scanning & SafeTensors + authenticated MLflow/Ray blueprints immediately.",
  },
  KC: {
    sku: "KC",
    name: "KeycloakGuard & Keycloak / OIDC Realm redirectUris / ROPC / PKCE S256 Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Keycloak & OIDC realm JSON auditor blocking wildcard redirectUris/webOrigins, ROPC directAccessGrantsEnabled MFA bypasses, disabled bruteForceProtected & fullScopeAllowed JWT bloat.",
    launchUrl: "keycloakguard.html",
    repoUrl: "https://youthmy11-ai.github.io/keycloakguard.html",
    deliveryHint:
      "Unlocks 100-file Keycloak realm/Terraform scanning & OAuth 2.1 PKCE S256 blueprints immediately.",
  },
  BQ: {
    sku: "BQ",
    name: "BigQueryGuard & Google BigQuery IAM / EXECUTE IMMEDIATE SQLi / FinOps Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Google BigQuery auditor blocking allAuthenticatedUsers public datasets, EXECUTE IMMEDIATE || SQLi, uncapped $6.25/TB scans & unmasked PII columns.",
    launchUrl: "bigqueryguard.html",
    repoUrl: "https://youthmy11-ai.github.io/bigqueryguard.html",
    deliveryHint:
      "Unlocks 100-file BigQuery SQL/dbt/Terraform scanning & maximum_bytes_billed + policy_tags blueprints immediately.",
  },
  FL: {
    sku: "FL",
    name: "FlutterGuard & Flutter / Dart TLS Pinning / SecureStorage / --obfuscate Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Flutter & Dart OWASP MASVS auditor blocking badCertificateCallback => true TLS MITM, plaintext SharedPreferences JWTs, unrestricted WebView JS channels & unobfuscated builds.",
    launchUrl: "flutterguard.html",
    repoUrl: "https://youthmy11-ai.github.io/flutterguard.html",
    deliveryHint:
      "Unlocks 100-file Flutter/Dart mobile scanning & FlutterSecureStorage + SecurityContext blueprints immediately.",
  },
  AZ: {
    sku: "AZ",
    name: "AzureGuard & Microsoft Azure Bicep / ARM Storage / Owner RBAC / Key Vault Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Microsoft Azure Bicep & ARM auditor blocking allowBlobPublicAccess: true, Owner/Contributor subscription GUIDs, public SSH/RDP NSGs & Key Vaults missing Purge Protection.",
    launchUrl: "azureguard.html",
    repoUrl: "https://youthmy11-ai.github.io/azureguard.html",
    deliveryHint:
      "Unlocks 100-file Azure Bicep/ARM repository scanning & CIS Microsoft Azure Foundations blueprints immediately.",
  },
  DB: {
    sku: "DB",
    name: "DatabricksGuard & Databricks / Spark Unity Catalog / DBFS / FinOps Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Databricks & Apache Spark auditor blocking legacy dbutils.fs.mount() keys, dbfs:/databricks/init cluster takeovers, spark.sql() injection & autotermination_minutes: 0 DBU burn.",
    launchUrl: "databricksguard.html",
    repoUrl: "https://youthmy11-ai.github.io/databricksguard.html",
    deliveryHint:
      "Unlocks 100-file PySpark/DAB/cluster scanning & Unity Catalog External Location blueprints immediately.",
  },
  WA: {
    sku: "WA",
    name: "WasmGuard & WebAssembly / WASI / Wasmtime / Spin Capability Sandbox Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline WebAssembly, WASI, Wasmtime & Fermyon Spin auditor blocking preopened_dir('/') host escapes, inherit_network() SSRF, missing fuel/epoch CPU bounds & 4GB memory.grow OOMs.",
    launchUrl: "wasmguard.html",
    repoUrl: "https://youthmy11-ai.github.io/wasmguard.html",
    deliveryHint:
      "Unlocks 100-file Wasmtime/Spin/Extism scanning & fuel-bounded capability sandbox blueprints immediately.",
  },
  AP: {
    sku: "AP",
    name: "KongGuard & Kong / APISIX / Envoy API Gateway Admin / Lua RCE / Auth Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Kong, Apache APISIX & Envoy API Gateway auditor blocking exposed 0.0.0.0:8001 Admin APIs, APISIX default admin keys, pre-function Lua os.execute RCE & unauthenticated routes.",
    launchUrl: "kongguard.html",
    repoUrl: "https://youthmy11-ai.github.io/kongguard.html",
    deliveryHint:
      "Unlocks 100-file Kong decK & APISIX scanning & Zero-Trust OIDC + Redis rate-limiting blueprints immediately.",
  },
  OR: {
    sku: "OR",
    name: "OracleGuard & CIS Oracle PL/SQL AUTHID / DBA Grants / UTL_HTTP Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline CIS Oracle Database & PL/SQL auditor blocking AUTHID DEFINER EXECUTE IMMEDIATE || SQLi escalation, GRANT DBA / SELECT ANY TABLE sprawl, wildcard UTL_HTTP ACLs & unlimited logins.",
    launchUrl: "oracleguard.html",
    repoUrl: "https://youthmy11-ai.github.io/oracleguard.html",
    deliveryHint:
      "Unlocks 100-file Oracle PL/SQL & Liquibase scanning & CIS Oracle invoker-rights blueprints immediately.",
  },
  SN: {
    sku: "SN",
    name: "SplunkGuard & Splunk SPL / SIEM runshellscript RCE, SEDCMD & SVC FinOps Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Splunk SPL & SIEM auditor blocking | runshellscript command injection, index=* / earliest=0 petabyte SVC scans, unmasked Bearer JWTs & join max=0 Search Head OOMs.",
    launchUrl: "splunkguard.html",
    repoUrl: "https://youthmy11-ai.github.io/splunkguard.html",
    deliveryHint:
      "Unlocks 100-file Splunk Enterprise & Cloud TA scanning & tstats + SEDCMD blueprints immediately.",
  },
  DK: {
    sku: "DK",
    name: "DbtGuard & dbt Core / Cloud profiles.yml Secret, Jinja SQLi & Incremental FinOps Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline dbt Core & Cloud auditor blocking plaintext profiles.yml passwords, run_query / post_hook Jinja var() SQLi, missing is_incremental() full scans & schema drift.",
    launchUrl: "dbtguard.html",
    repoUrl: "https://youthmy11-ai.github.io/dbtguard.html",
    deliveryHint:
      "Unlocks 100-file dbt project scanning & env_var() + incremental contract blueprints immediately.",
  },
  EX: {
    sku: "EX",
    name: "EnvoyGuard & Envoy Proxy / Istio :9901 Admin, ext_authz, XFF & STRICT mTLS Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Envoy Proxy & Istio Service Mesh auditor blocking 0.0.0.0:9901 admin exposure, ext_authz failure_mode_allow bypasses, use_remote_address: false XFF spoofing & PERMISSIVE mTLS.",
    launchUrl: "envoyguard.html",
    repoUrl: "https://youthmy11-ai.github.io/envoyguard.html",
    deliveryHint:
      "Unlocks 100-file Envoy & Istio mesh scanning & STRICT mTLS blueprints immediately.",
  },
  GR: {
    sku: "GR",
    name: "GrafanaGuard & Grafana / Prometheus Anonymous Admin, TSDB Wipe & Plugin RCE Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Grafana & Prometheus observability auditor blocking [auth.anonymous] Admin/Editor bypasses, 0.0.0.0:9090 --web.enable-admin-api TSDB wipes, unsigned Go plugins & disable_sanitize_html XSS.",
    launchUrl: "grafanaguard.html",
    repoUrl: "https://youthmy11-ai.github.io/grafanaguard.html",
    deliveryHint:
      "Unlocks 100-file Grafana provisioning & Prometheus stack scanning & secureJsonData blueprints immediately.",
  },
  OP: {
    sku: "OP",
    name: "OpaGuard & OPA / Rego / Gatekeeper Fail-Open, :8181 Auth & http.send SSRF Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Open Policy Agent (OPA), Rego & Gatekeeper auditor blocking fail-open default allow := true rules, unauthenticated 0.0.0.0:8181 servers, http.send() SSRF & dryrun bypasses.",
    launchUrl: "opaguard.html",
    repoUrl: "https://youthmy11-ai.github.io/opaguard.html",
    deliveryHint:
      "Unlocks 100-file Rego & Gatekeeper policy scanning & fail-closed Rego v1 blueprints immediately.",
  },
  CL: {
    sku: "CL",
    name: "CiliumGuard & Cilium eBPF NetworkPolicy, Hubble mTLS & CAP_BPF Escape Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Cilium eBPF & Hubble auditor blocking toEntities: [world] C2 egress, plaintext Hubble Relay, policyEnforcementMode: never & workload CAP_BPF escapes.",
    launchUrl: "ciliumguard.html",
    repoUrl: "https://youthmy11-ai.github.io/ciliumguard.html",
    deliveryHint:
      "Unlocks 100-file Cilium CNI & Hubble scanning & WireGuard + toFQDNs blueprints immediately.",
  },
  ZK: {
    sku: "ZK",
    name: "ZookeeperGuard & ZooKeeper / CIS etcd :2181/:2379 ACL, 4lw & mTLS Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline ZooKeeper & CIS Kubernetes etcd auditor blocking plaintext http://0.0.0.0:2379 Secret dumps, world:anyone znode ACLs, 4lw.commands.whitelist=* recon & --auto-tls MITM.",
    launchUrl: "zookeeperguard.html",
    repoUrl: "https://youthmy11-ai.github.io/zookeeperguard.html",
    deliveryHint:
      "Unlocks 100-file ZooKeeper & etcd scanning & SASL + PKI mTLS blueprints immediately.",
  },
  TY: {
    sku: "TY",
    name: "TrivyGuard & Trivy / Grype Container CVE Gate, .trivyignore Expiry & Secret Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Trivy & Grype container CVE gate auditor blocking exit-code: 0 CRITICAL bypasses, permanent .trivyignore waivers without exp: dates, skip-db-update & missing layer secret scans.",
    launchUrl: "trivyguard.html",
    repoUrl: "https://youthmy11-ai.github.io/trivyguard.html",
    deliveryHint:
      "Unlocks 100-file Trivy & .trivyignore governance scanning & blocking CVE gate blueprints immediately.",
  },
  AR: {
    sku: "AR",
    name: "ArgoWorkflowGuard & Argo Workflows / Tekton Shell Injection, DinD & SA Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Argo Workflows & Tekton CI auditor blocking {{workflow.parameters.*}} sh -c command injection, privileged Docker-in-Docker host escapes, argo-admin SA tokens & HTTP artifacts.",
    launchUrl: "argoworkflowguard.html",
    repoUrl: "https://youthmy11-ai.github.io/argoworkflowguard.html",
    deliveryHint:
      "Unlocks 100-file Argo Workflows & Tekton scanning & rootless Kaniko blueprints immediately.",
  },
  VX: {
    sku: "VX",
    name: "VertexGuard & AWS Bedrock / Google Vertex AI Guardrails, CMEK & FinOps Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline AWS Bedrock & Google Vertex AI auditor blocking BLOCK_NONE safety bypasses, missing Bedrock guardrailIdentifier PII filters, unencrypted invocation logs & idle GPU replicas.",
    launchUrl: "vertexguard.html",
    repoUrl: "https://youthmy11-ai.github.io/vertexguard.html",
    deliveryHint:
      "Unlocks 100-file Bedrock & Vertex AI SDK/Terraform scanning & Guardrail + CMEK blueprints immediately.",
  },
  MX: {
    sku: "MX",
    name: "MysqlGuard & CIS MySQL 8 / MariaDB local_infile, secure_file_priv & TLS Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline CIS MySQL 8, MariaDB & Vitess auditor blocking local_infile = ON client file theft, empty secure_file_priv INTO OUTFILE webshells, 'root'@'%' grants & cleartext 0.0.0.0:3306 binds.",
    launchUrl: "mysqlguard.html",
    repoUrl: "https://youthmy11-ai.github.io/mysqlguard.html",
    deliveryHint:
      "Unlocks 100-file MySQL/MariaDB scanning & CIS Level-2 blueprints immediately.",
  },
  WD: {
    sku: "WD",
    name: "SystemdGuard & Linux systemd DynamicUser, ProtectSystem=strict & LoadCredential Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Linux systemd .service auditor blocking User=root daemons, CAP_SYS_ADMIN / CAP_NET_RAW escapes, missing ProtectSystem=strict & inline Environment= secrets.",
    launchUrl: "systemdguard.html",
    repoUrl: "https://youthmy11-ai.github.io/systemdguard.html",
    deliveryHint:
      "Unlocks 100-file systemd unit scanning & LoadCredentialEncrypted blueprints immediately.",
  },
  OS: {
    sku: "OS",
    name: "FalcoGuard & Falco / Tetragon eBPF Syscall-Drop, Rule-Override & gRPC mTLS Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Falco & Tetragon eBPF runtime auditor blocking syscall_event_drops: ignore blindspots, disabled container shell rules, 0.0.0.0:5060 gRPC & HTTP webhook tokens.",
    launchUrl: "falcoguard.html",
    repoUrl: "https://youthmy11-ai.github.io/falcoguard.html",
    deliveryHint:
      "Unlocks 100-file Falco YAML & ruleset scanning & modern_ebpf mTLS blueprints immediately.",
  },
  HB: {
    sku: "HB",
    name: "HarborGuard & Harbor / ECR OCI Registry Immutability, Cosign & Robot Token Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Harbor, AWS ECR & OCI Registry auditor blocking public: true anonymous pulls, MUTABLE tags, disabled Sigstore Cosign content trust & duration: -1 robot tokens.",
    launchUrl: "harborguard.html",
    repoUrl: "https://youthmy11-ai.github.io/harborguard.html",
    deliveryHint:
      "Unlocks 100-file OCI registry scanning & IMMUTABLE Cosign supply-chain blueprints immediately.",
  },
  MC: {
    sku: "MC",
    name: "MemcachedGuard & Memcached UDP 11211 Amplification, SASL & TLS Security Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline Memcached cache auditor blocking -U 11211 51,000x UDP reflection, 0.0.0.0 binds, missing -S SASL auth, cleartext TCP & flush_all stampede commands.",
    launchUrl: "memcachedguard.html",
    repoUrl: "https://youthmy11-ai.github.io/memcachedguard.html",
    deliveryHint:
      "Unlocks 100-file Memcached config scanning & -U 0 SASL + TLS blueprints immediately.",
  },
  HX: {
    sku: "HX",
    name: "ConsulGuard & HashiCorp Consul / Nomad ACL Deny, raw_exec & mTLS Security Studio Pro",
    priceUsd: 15,
    billing: "Lifetime License",
    tagline:
      "Offline HashiCorp Consul & Nomad HCL auditor blocking default_policy = allow anonymous control, Nomad raw_exec / Consul script-check RCE, missing RPC mTLS & inline UUID tokens.",
    launchUrl: "consulguard.html",
    repoUrl: "https://youthmy11-ai.github.io/consulguard.html",
    deliveryHint:
      "Unlocks 100-file Consul & Nomad HCL scanning & fail-closed mTLS ACL blueprints immediately.",
  },
  BUNDLE: {
    sku: "BUNDLE",
    name: "All-Access Creator & Freelancer Bundle",
    priceUsd: 35,
    compareAtUsd: 2104,
    savingsUsd: 2069,
    billing: "Lifetime All-Access",
    tagline:
      "Unlocks ALL 140 Commercial Pro Suites + 147 Web Apps ($2,104 combined value — Save $2,069!): AutoShorts v1.2, WebLead v1.2, PlayLaunch, PromptVault, SnapPress, DocuClean, SchemaSEO, HookReplay, QrCampaign, DataVault, HarShield, CronPulse, SpecDiff, LocaleSync, LicenseAudit, SqlExplain, HeaderGuard, ComposeGuard, LogPulse, JwtAuth, DnsGuard, RegexBench, EnvSync, PiiMask, MockApi, GitAudit, KubeGuard, GraphqlGuard, TerraGuard, CertWatch, GhActionsGuard, CostGuard, SloGuard, A11yGuard, CurlTest, RedisGuard, PgMigrate, NginxGuard, OAuthGuard, KafkaPulse, SshGuard, TypeForge, OtelGuard, McpGuard, CacheGuard, RagGuard, BillingGuard, ParquetGuard, CorsGuard, PasskeyGuard, GrpcGuard, SsrfGuard, QueueGuard, KmsGuard, HelmGuard, SamlGuard, PoolGuard, RlsGuard, EdgeGuard, LlmGuard, DepGuard, WsGuard, IamGuard, UploadGuard, CsrfGuard, NosqlGuard, RateLimitGuard, DeserializeGuard, XxeGuard, SstiGuard, RedirectGuard, CmdGuard, CsvGuard, SqliGuard, AbacGuard, DomGuard, CryptoGuard, RaceGuard, BoplaGuard, PathGuard, DosGuard, ZipGuard, LogGuard, BflaGuard, ApiTrustGuard, TakeoverGuard, MfaGuard, ClickjackGuard, LdapGuard, SmuggleGuard, SmtpGuard, Web3Guard, AndroidGuard, IosGuard, LambdaGuard, VaultGuard, NextGuard, ElasticGuard, SbomGuard, KubeRbacGuard, TrpcGuard, CaddyGuard, PrismaGuard, TemporalGuard, ClickHouseGuard, FastApiGuard, CloudRunGuard, DenoGuard, SnowflakeGuard, PlaywrightGuard, AirflowGuard, RabbitGuard, N8nGuard, ViteGuard, MlflowGuard, KeycloakGuard, BigQueryGuard, FlutterGuard, AzureGuard, DatabricksGuard, WasmGuard, KongGuard, OracleGuard, SplunkGuard, DbtGuard, EnvoyGuard, GrafanaGuard, OpaGuard, CiliumGuard, ZookeeperGuard, TrivyGuard, ArgoWorkflowGuard, VertexGuard, MysqlGuard, SystemdGuard, FalcoGuard, HarborGuard, MemcachedGuard, ConsulGuard & CryptoBill Pro.",
    launchUrl: "desktop-studios.html",
    repoUrl: "https://github.com/youthmy11-ai",
    deliveryHint:
      "Instantly unlocks every ForgeSuite Web Pro app AND all 139 Desktop/MV3 Pro Suites (140 Pro Suites · $2,104 combined value — Save $2,069)!",
  },
});

const VALID_TIERS = new Set(["CB", "AS", "WL", "PL", "PV", "SP", "DC", "SS", "HR", "QC", "DV", "HS", "CP", "SD", "LS", "LA", "SE", "HG", "CG", "LP", "JA", "DG", "RB", "ES", "PM", "MA", "GA", "KG", "GG", "TG", "CW", "GH", "CF", "SL", "AY", "CT", "RG", "PG", "NG", "OA", "KP", "SH", "TF", "OT", "MG", "CH", "RV", "BG", "PQ", "CR", "PK", "GP", "SF", "QG", "KM", "HM", "SM", "PB", "RL", "EG", "LG", "DP", "WS", "IM", "UP", "CS", "NS", "RT", "DS", "XX", "ST", "RD", "CM", "CV", "SQ", "AB", "DM", "CY", "RC", "BP", "PT", "DO", "ZP", "LF", "BF", "AT", "TK", "MF", "CJ", "LD", "SG", "EM", "WC", "AD", "IO", "FN", "VA", "NX", "EL", "SB", "KT", "TR", "CD", "PR", "TM", "CK", "FA", "CN", "DN", "SW", "PW", "AF", "MQ", "N8", "VT", "ML", "KC", "BQ", "FL", "AZ", "DB", "WA", "AP", "OR", "SN", "DK", "EX", "GR", "OP", "CL", "ZK", "TY", "AR", "VX", "MX", "WD", "OS", "HB", "MC", "HX", "BUNDLE"]);
const LICENSE_KEY_REGEX =
  /^FS-PRO-(CB|AS|WL|PL|PV|SP|DC|SS|HR|QC|DV|HS|CP|SD|LS|LA|SE|HG|CG|LP|JA|DG|RB|ES|PM|MA|GA|KG|GG|TG|CW|GH|CF|SL|AY|CT|RG|PG|NG|OA|KP|SH|TF|OT|MG|CH|RV|BG|PQ|CR|PK|GP|SF|QG|KM|HM|SM|PB|RL|EG|LG|DP|WS|IM|UP|CS|NS|RT|DS|XX|ST|RD|CM|CV|SQ|AB|DM|CY|RC|BP|PT|DO|ZP|LF|BF|AT|TK|MF|CJ|LD|SG|EM|WC|AD|IO|FN|VA|NX|EL|SB|KT|TR|CD|PR|TM|CK|FA|CN|DN|SW|PW|AF|MQ|N8|VT|ML|KC|BQ|FL|AZ|DB|WA|AP|OR|SN|DK|EX|GR|OP|CL|ZK|TY|AR|VX|MX|WD|OS|HB|MC|HX|BUNDLE)-([A-Z0-9]{8})(?:-([A-Z0-9]{4}))?$/;
const STORAGE_LICENSES_KEY = "forgesuite_licenses_v1";
const STORAGE_CB_PRO_KEY = "cryptobill_pro_license_v1";

function fnv1a32(str, seed = 0x811c9dc5) {
  let hash = seed >>> 0;
  for (let i = 0; i < str.length; i += 1) {
    hash ^= str.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

function avalanche32(x) {
  let h = x >>> 0;
  h ^= h >>> 16;
  h = Math.imul(h, 0x7feb352d) >>> 0;
  h ^= h >>> 15;
  h = Math.imul(h, 0x846ca68b) >>> 0;
  h ^= h >>> 16;
  return h >>> 0;
}

function toBase36Padded(num, length) {
  const mod = 36 ** length;
  return (Math.abs(num) % mod).toString(36).toUpperCase().padStart(length, "0");
}

function computeChecksum2(prefixAndBody6) {
  const h = avalanche32(fnv1a32(`FS_CHK2|${prefixAndBody6}`, 0x9e3779b9));
  return toBase36Padded(h, 2);
}

/**
 * Shared 4-hex-digit FNV-1a 32-bit folded 16-bit checksum.
 * Matches AutoShorts Studio (Python) and WebLead Extractor (Chrome MV3) offline verifiers.
 */
function computeChecksum4(prefixAndCode8) {
  const h = fnv1a32(prefixAndCode8, 0x811c9dc5);
  const folded = ((h >>> 16) ^ (h & 0xffff)) & 0xffff;
  return folded.toString(16).toUpperCase().padStart(4, "0");
}

/**
 * Deterministically generates a checksummed Pro license key matching:
 * ^FS-PRO-(CB|AS|WL|BUNDLE)-[A-Z0-9]{8}(-[0-9A-F]{4})?$
 * @param {'CB'|'AS'|'WL'|'BUNDLE'} tier
 * @param {string} seed
 * @returns {string}
 */
export function generateLicenseKey(tier, seed) {
  const normalizedTier = VALID_TIERS.has(String(tier || "").toUpperCase())
    ? String(tier).toUpperCase()
    : "CB";
  const seedStr = String(seed || "default-seed");
  const h1 = avalanche32(fnv1a32(`${normalizedTier}|A|${seedStr}`, 0x811c9dc5));
  const h2 = avalanche32(fnv1a32(`${normalizedTier}|B|${seedStr}`, 0x13198a2e));
  const body6 = toBase36Padded(h1, 3) + toBase36Padded(h2, 3);
  const prefixBody6 = `FS-PRO-${normalizedTier}-${body6}`;
  const chk2 = computeChecksum2(prefixBody6);
  const code8 = `${body6}${chk2}`;
  const chk4 = computeChecksum4(`FS-PRO-${normalizedTier}-${code8}`);
  return `FS-PRO-${normalizedTier}-${code8}-${chk4}`;
}

/**
 * Validates format and deterministic embedded checksum of a ForgeSuite license key.
 * @param {string} key
 * @returns {boolean}
 */
export function validateLicenseKeyFormat(key) {
  if (typeof key !== "string") return false;
  const normalized = key.trim().toUpperCase();
  const match = normalized.match(LICENSE_KEY_REGEX);
  if (!match) return false;

  const [, tier, code8, chk4] = match;
  if (code8 === "00000000") return false;
  if (chk4 !== undefined) {
    if (!/^[0-9A-F]{4}$/.test(chk4)) return false;
    const expectedChk4 = computeChecksum4(`FS-PRO-${tier}-${code8}`);
    return chk4 === expectedChk4;
  }
  const expectedChk2 = computeChecksum2(`FS-PRO-${tier}-${code8.slice(0, 6)}`);
  return code8.slice(6, 8) === expectedChk2;
}

/**
 * Parses a validated license key and returns unlocked SKUs.
 * @param {string} key
 */
export function parseLicenseKey(key) {
  if (!validateLicenseKeyFormat(key)) {
    return { valid: false, tier: null, key: null, unlocks: [] };
  }
  const normalized = key.trim().toUpperCase();
  const match = normalized.match(LICENSE_KEY_REGEX);
  const tier = match[1];
  const unlocks = tier === "BUNDLE" ? ["CB", "AS", "WL", "BUNDLE"] : [tier];
  return { valid: true, tier, key: normalized, unlocks };
}

function usdToWei18(amountUsd) {
  const microUsd = BigInt(Math.round(Number(amountUsd) * 1_000_000));
  return microUsd * 10n ** 12n;
}

function wei18ToUsdFloat(weiBigInt) {
  const microUsd = weiBigInt / 10n ** 12n;
  return Number(microUsd) / 1_000_000;
}

function inferTierFromAmount(expectedAmountUsd, requestedTier) {
  if (requestedTier && VALID_TIERS.has(String(requestedTier).toUpperCase())) {
    return String(requestedTier).toUpperCase();
  }
  if (expectedAmountUsd >= 35) return "BUNDLE";
  if (expectedAmountUsd >= 19) return "AS";
  return "CB";
}

/**
 * Pure, deterministic verifier for BSC USDT (BEP20) transaction receipts.
 * Checks status === "0x1", BSC USDT contract, ERC-20 Transfer topic0,
 * padded recipient address in topics[2], and 18-decimal BigInt amount (0.5% tolerance).
 *
 * @param {object} receipt - JSON-RPC eth_getTransactionReceipt result object
 * @param {number} expectedAmountUsd - Expected payment amount in USD/USDT
 * @param {string} [expectedToAddress] - Expected receiving address (defaults to official BEP20 address)
 * @param {{ tier?: string, tolerancePct?: number, txHash?: string }} [options]
 */
export function verifyBscUsdtReceipt(
  receipt,
  expectedAmountUsd,
  expectedToAddress = OFFICIAL_CHANNELS.usdtBep20,
  options = {}
) {
  if (!receipt || typeof receipt !== "object") {
    return { verified: false, reason: "Transaction receipt is empty or invalid." };
  }

  const status = String(receipt.status || "").toLowerCase();
  if (status !== "0x1") {
    return {
      verified: false,
      reason: "Transaction failed or is not confirmed (status !== 0x1).",
    };
  }

  if (!Array.isArray(receipt.logs) || receipt.logs.length === 0) {
    return { verified: false, reason: "Transaction receipt contains no event logs." };
  }

  if (!Number.isFinite(Number(expectedAmountUsd)) || Number(expectedAmountUsd) <= 0) {
    return { verified: false, reason: "Expected payment amount must be greater than 0." };
  }

  const targetAddress = String(
    expectedToAddress || OFFICIAL_CHANNELS.usdtBep20
  ).toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(targetAddress)) {
    return { verified: false, reason: "Invalid expected recipient BEP20 address." };
  }

  const expectedContract = OFFICIAL_CHANNELS.bscUsdtContract.toLowerCase();
  const expectedWei = usdToWei18(expectedAmountUsd);
  const tolerancePct =
    typeof options.tolerancePct === "number" ? options.tolerancePct : 0.005;
  const bpsKeep = BigInt(Math.max(0, Math.round((1 - tolerancePct) * 10000)));
  const minRequiredWei = (expectedWei * bpsKeep) / 10000n;

  let sawUsdtTransfer = false;
  let sawOtherRecipient = false;
  let sawMalformedLog = false;
  let maxInsufficientWei = null;

  for (let i = 0; i < receipt.logs.length; i += 1) {
    const log = receipt.logs[i];
    if (!log || typeof log !== "object") continue;

    const logContract = String(log.address || "").toLowerCase();
    if (logContract !== expectedContract) continue;

    if (!Array.isArray(log.topics) || log.topics.length === 0) {
      sawMalformedLog = true;
      continue;
    }

    const topic0 = String(log.topics[0] || "").toLowerCase();
    if (topic0 !== ERC20_TRANSFER_TOPIC0) continue;

    sawUsdtTransfer = true;
    if (log.topics.length < 3) {
      sawMalformedLog = true;
      continue;
    }

    const topic2 = String(log.topics[2] || "");
    if (!/^0x0{24}[0-9a-fA-F]{40}$/.test(topic2)) {
      sawMalformedLog = true;
      continue;
    }

    const toAddress = `0x${topic2.slice(-40).toLowerCase()}`;
    if (toAddress !== targetAddress) {
      sawOtherRecipient = true;
      continue;
    }

    const rawData = String(log.data || "");
    if (!/^0x[0-9a-fA-F]{1,64}$/.test(rawData)) {
      sawMalformedLog = true;
      continue;
    }

    const amountWei = BigInt(rawData);
    if (amountWei < minRequiredWei) {
      if (maxInsufficientWei === null || amountWei > maxInsufficientWei) {
        maxInsufficientWei = amountWei;
      }
      continue;
    }

    const amountUsd = wei18ToUsdFloat(amountWei);
    const tier = inferTierFromAmount(Number(expectedAmountUsd), options.tier);
    const txHash = String(receipt.transactionHash || options.txHash || "");
    const seed = `${tier}|${txHash.toLowerCase()}|${i}|${amountWei.toString()}`;
    const licenseKey = generateLicenseKey(tier, seed);

    return {
      verified: true,
      amountUsd,
      amountWei: amountWei.toString(),
      txHash,
      to: toAddress,
      token: "USDT-BEP20",
      contract: OFFICIAL_CHANNELS.bscUsdtContract,
      tier,
      licenseKey,
    };
  }

  if (maxInsufficientWei !== null) {
    const received = wei18ToUsdFloat(maxInsufficientWei);
    return {
      verified: false,
      reason: `Insufficient USDT amount (${received} USDT received, expected $${Number(expectedAmountUsd).toFixed(2)}).`,
    };
  }

  if (sawMalformedLog) {
    return {
      verified: false,
      reason: "Malformed ERC-20 Transfer log detected in receipt.",
    };
  }

  if (sawOtherRecipient || sawUsdtTransfer) {
    return {
      verified: false,
      reason: `No USDT-BEP20 Transfer log to official address ${targetAddress} found.`,
    };
  }

  return {
    verified: false,
    reason: "No BSC USDT (BEP20) Transfer event found in this transaction.",
  };
}

/**
 * Fetches transaction receipt from BSC public JSON-RPC nodes with automatic fallback
 * and verifies USDT-BEP20 payment against official receiving address.
 *
 * @param {string} txHash
 * @param {number} expectedAmountUsd
 * @param {{ tier?: string, endpoints?: string[], fetchImpl?: typeof fetch, expectedToAddress?: string }} [options]
 */
export async function verifyBscUsdtTxOnChain(
  txHash,
  expectedAmountUsd,
  options = {}
) {
  const cleanHash = String(txHash || "").trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(cleanHash)) {
    return {
      verified: false,
      reason: "Invalid BSC transaction hash format (must start with 0x followed by 64 hex chars).",
    };
  }

  const fetchImpl = options.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    return {
      verified: false,
      reason: "Fetch API is unavailable in this environment.",
    };
  }

  const endpoints =
    Array.isArray(options.endpoints) && options.endpoints.length > 0
      ? options.endpoints
      : BSC_RPC_ENDPOINTS;

  let lastError = null;
  let sawNullResult = false;
  for (const endpoint of endpoints) {
    try {
      const response = await fetchImpl(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "eth_getTransactionReceipt",
          params: [cleanHash],
        }),
      });
      if (!response.ok) {
        lastError = `RPC HTTP ${response.status}`;
        continue;
      }
      const payload = await response.json();
      if (payload && payload.error) {
        lastError = payload.error.message || "RPC returned error";
        continue;
      }
      if (!payload || payload.result === null || payload.result === undefined) {
        sawNullResult = true;
        continue;
      }
      return verifyBscUsdtReceipt(
        payload.result,
        expectedAmountUsd,
        options.expectedToAddress || OFFICIAL_CHANNELS.usdtBep20,
        { ...options, txHash: cleanHash }
      );
    } catch (err) {
      lastError = err && err.message ? err.message : "Network error";
    }
  }

  if (sawNullResult) {
    return {
      verified: false,
      pending: true,
      reason:
        "Transaction is not indexed or still pending confirmation on BSC. Wait ~5–10 seconds and try again.",
    };
  }

  return {
    verified: false,
    reason: `Unable to reach BSC RPC nodes (${lastError || "connection failed"}). Please retry or email your TxHash to ${OFFICIAL_CHANNELS.supportEmail}.`,
  };
}

/**
 * Pure, deterministic verifier for Solana SPL USDC transfers via `getTransaction` result.
 * Validates `meta.err === null`, USDC mint, official Solana wallet owner, and 6-decimal net credit.
 * Handles newly created destination ATAs (absent from `preTokenBalances`) and prevents self-transfer inflation.
 *
 * @param {object} txResult
 * @param {number} expectedAmountUsd
 * @param {string} [expectedOwner]
 * @param {{ tier?: string, tolerancePct?: number, signature?: string }} [options]
 */
export function verifySolanaUsdcTx(
  txResult,
  expectedAmountUsd,
  expectedOwner = OFFICIAL_CHANNELS.solanaUsdc,
  options = {}
) {
  if (!txResult || typeof txResult !== "object" || !txResult.meta) {
    return { verified: false, reason: "Solana transaction payload is empty or invalid." };
  }
  if (txResult.meta.err !== null && txResult.meta.err !== undefined) {
    return { verified: false, reason: "Solana transaction failed on-chain (meta.err !== null)." };
  }
  if (!Number.isFinite(Number(expectedAmountUsd)) || Number(expectedAmountUsd) <= 0) {
    return { verified: false, reason: "Expected payment amount must be greater than 0." };
  }

  const targetOwner = String(expectedOwner || OFFICIAL_CHANNELS.solanaUsdc).trim();
  const targetMint = OFFICIAL_CHANNELS.solanaUsdcMint;
  const preList = Array.isArray(txResult.meta.preTokenBalances)
    ? txResult.meta.preTokenBalances
    : [];
  const postList = Array.isArray(txResult.meta.postTokenBalances)
    ? txResult.meta.postTokenBalances
    : [];

  let totalPreMicro = 0n;
  for (const b of preList) {
    if (
      b &&
      b.mint === targetMint &&
      b.owner === targetOwner &&
      b.uiTokenAmount?.amount != null &&
      /^\d+$/.test(String(b.uiTokenAmount.amount))
    ) {
      totalPreMicro += BigInt(b.uiTokenAmount.amount);
    }
  }

  let totalPostMicro = 0n;
  for (const b of postList) {
    if (
      b &&
      b.mint === targetMint &&
      b.owner === targetOwner &&
      b.uiTokenAmount?.amount != null &&
      /^\d+$/.test(String(b.uiTokenAmount.amount))
    ) {
      totalPostMicro += BigInt(b.uiTokenAmount.amount);
    }
  }

  const totalCreditedMicro =
    totalPostMicro > totalPreMicro ? totalPostMicro - totalPreMicro : 0n;

  if (totalCreditedMicro === 0n) {
    return {
      verified: false,
      reason: `No SPL USDC credit to official Solana wallet ${targetOwner} found in this transaction.`,
    };
  }

  const expectedMicro = BigInt(Math.round(Number(expectedAmountUsd) * 1_000_000));
  const tolerancePct = typeof options.tolerancePct === "number" ? options.tolerancePct : 0.005;
  const bpsKeep = BigInt(Math.max(0, Math.round((1 - tolerancePct) * 10000)));
  const minRequiredMicro = (expectedMicro * bpsKeep) / 10000n;

  if (totalCreditedMicro < minRequiredMicro) {
    const received = Number(totalCreditedMicro) / 1_000_000;
    const receivedStr =
      received > 0 && received < 0.01
        ? received.toFixed(6).replace(/0+$/, "")
        : received.toFixed(2);
    return {
      verified: false,
      reason: `Insufficient USDC amount (${receivedStr} USDC received, expected $${Number(expectedAmountUsd).toFixed(2)}).`,
    };
  }

  const amountUsd = Number(totalCreditedMicro) / 1_000_000;
  const tier = inferTierFromAmount(Number(expectedAmountUsd), options.tier);
  const sig = String(
    options.signature || txResult.transaction?.signatures?.[0] || ""
  ).trim();
  const seed = `${tier}|SOL|${sig}|${totalCreditedMicro.toString()}`;
  const licenseKey = generateLicenseKey(tier, seed);

  return {
    verified: true,
    amountUsd,
    amountMicro: totalCreditedMicro.toString(),
    txHash: sig,
    to: targetOwner,
    token: "USDC-SOLANA",
    mint: targetMint,
    tier,
    licenseKey,
  };
}

/**
 * Fetches Solana transaction via CORS-enabled JSON-RPC `getTransaction` with automatic multi-node fallback
 * and verifies SPL USDC payment.
 */
export async function verifySolanaUsdcTxOnChain(
  signature,
  expectedAmountUsd,
  options = {}
) {
  const cleanSig = String(signature || "").trim();
  if (!/^[1-9A-HJ-NP-Za-km-z]{64,92}$/.test(cleanSig)) {
    return {
      verified: false,
      reason: "Invalid Solana transaction signature format (base58 string expected).",
    };
  }

  const fetchImpl = options.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    return { verified: false, reason: "Fetch API is unavailable in this environment." };
  }

  const endpoints =
    Array.isArray(options.endpoints) && options.endpoints.length > 0
      ? options.endpoints
      : SOLANA_RPC_ENDPOINTS;

  let lastError = null;
  let sawNullResult = false;
  for (const endpoint of endpoints) {
    try {
      const response = await fetchImpl(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "getTransaction",
          params: [
            cleanSig,
            {
              encoding: "jsonParsed",
              commitment: "confirmed",
              maxSupportedTransactionVersion: 0,
            },
          ],
        }),
      });
      if (!response.ok) {
        lastError = `Solana RPC HTTP ${response.status}`;
        continue;
      }
      const payload = await response.json();
      if (payload && payload.error) {
        lastError = payload.error.message || "Solana RPC error";
        continue;
      }
      if (!payload || payload.result === null || payload.result === undefined) {
        sawNullResult = true;
        continue;
      }
      return verifySolanaUsdcTx(
        payload.result,
        expectedAmountUsd,
        options.expectedToAddress || OFFICIAL_CHANNELS.solanaUsdc,
        { ...options, signature: cleanSig }
      );
    } catch (err) {
      lastError = err && err.message ? err.message : "Network error";
    }
  }

  if (sawNullResult) {
    return {
      verified: false,
      pending: true,
      reason:
        "Transaction is not confirmed or indexed yet on Solana mainnet. Wait a few seconds and retry.",
    };
  }

  return {
    verified: false,
    reason: `Unable to reach Solana RPC nodes (${lastError || "connection failed"}). Retry or email signature to ${OFFICIAL_CHANNELS.supportEmail}.`,
  };
}

/**
 * Builds the official PayPal.com checkout redirect URL targeting min4444st@gmail.com.
 * @param {{ itemName: string, amountUsd: number|string, sku?: string, businessEmail?: string, currencyCode?: string }} params
 * @returns {string}
 */
export function buildPaypalCheckoutUrl({
  itemName,
  amountUsd,
  sku,
  businessEmail = OFFICIAL_CHANNELS.paypalEmail,
  currencyCode = "USD",
}) {
  const numericAmount = Number(amountUsd);
  const formattedAmount =
    Number.isFinite(numericAmount) && numericAmount > 0
      ? numericAmount.toFixed(2)
      : "15.00";

  const params = new URLSearchParams({
    cmd: "_xclick",
    business: businessEmail,
    item_name: String(itemName || "ForgeSuite Pro License"),
    amount: formattedAmount,
    currency_code: String(currencyCode || "USD").toUpperCase(),
    no_shipping: "1",
  });
  if (sku) {
    params.set("item_number", String(sku));
  }
  return `https://www.paypal.com/cgi-bin/webscr?${params.toString()}`;
}

/**
 * Builds a pre-filled mailto: link for manual receipt verification via youthmy11@gmail.com.
 * @param {{ productName: string, sku?: string, amountUsd: number|string, paymentMethod: string, referenceId?: string, customerEmail?: string }} params
 * @returns {string}
 */
export function buildMailtoReceiptUrl({
  productName,
  sku = "",
  amountUsd,
  paymentMethod,
  referenceId = "",
  customerEmail = "",
}) {
  const formattedAmount = Number.isFinite(Number(amountUsd))
    ? `$${Number(amountUsd).toFixed(2)} USD`
    : String(amountUsd || "");
  const skuTag = sku ? ` [${sku}]` : "";
  const subject = `[ForgeSuite Receipt] ${productName}${skuTag} - ${paymentMethod}`;
  const bodyLines = [
    "Hello ForgeSuite Support,",
    "",
    "I completed payment and would like license verification / Pro delivery:",
    `- Product: ${productName}${skuTag}`,
    `- Amount: ${formattedAmount}`,
    `- Payment Method: ${paymentMethod}`,
    `- TxHash / Order ID: ${referenceId || "<paste TxHash or Order ID here>"}`,
    `- Delivery Email: ${customerEmail || "<your email address>"}`,
    "",
    "Thank you!",
  ];
  const query = new URLSearchParams({
    subject,
    body: bodyLines.join("\n"),
  });
  return `mailto:${OFFICIAL_CHANNELS.supportEmail}?${query.toString().replaceAll("+", "%20")}`;
}

/* ============================================================================
 * Browser Storage & License Persistence Helpers
 * ========================================================================== */

function getSafeStorage() {
  try {
    if (typeof globalThis !== "undefined" && globalThis.localStorage) {
      return globalThis.localStorage;
    }
  } catch {
    return null;
  }
  return null;
}

export function getStoredLicenses() {
  const storage = getSafeStorage();
  if (!storage) return [];
  try {
    const raw = storage.getItem(STORAGE_LICENSES_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed)
      ? parsed.filter((entry) => entry && validateLicenseKeyFormat(entry.key))
      : [];
  } catch {
    return [];
  }
}

export function saveVerifiedLicense(entry) {
  const parsed = parseLicenseKey(entry && entry.key);
  if (!parsed.valid) return false;

  const record = {
    key: parsed.key,
    tier: parsed.tier,
    unlocks: parsed.unlocks,
    txHash: entry.txHash || "",
    token: entry.token || "MANUAL",
    amountUsd: entry.amountUsd || 0,
    verifiedAt: entry.verifiedAt || new Date().toISOString(),
  };

  const storage = getSafeStorage();
  if (storage) {
    try {
      const existing = getStoredLicenses().filter((item) => item.key !== parsed.key);
      existing.unshift(record);
      storage.setItem(STORAGE_LICENSES_KEY, JSON.stringify(existing));
      if (parsed.unlocks.includes("CB")) {
        storage.setItem(STORAGE_CB_PRO_KEY, parsed.key);
      }
    } catch {
      // Ignore storage quota / private mode restrictions and still return record
    }
  }
  return record;
}

export function activateLicenseKey(rawKey) {
  const parsed = parseLicenseKey(rawKey);
  if (!parsed.valid) {
    return {
      ok: false,
      reason:
        "Invalid License Key format or checksum. Expected format: FS-PRO-(CB|AS|WL|BUNDLE)-XXXXXXXX-XXXX",
    };
  }
  const saved = saveVerifiedLicense({
    key: parsed.key,
    token: "LICENSE-KEY",
    amountUsd: PRODUCTS[parsed.tier]?.priceUsd || 15,
  });
  return { ok: true, tier: parsed.tier, unlocks: parsed.unlocks, key: parsed.key, saved };
}

export function hasUnlockedTier(tier) {
  const target = String(tier || "CB").toUpperCase();
  const licenses = getStoredLicenses();
  if (
    licenses.some(
      (item) =>
        Array.isArray(item.unlocks)
          ? item.unlocks.includes(target)
          : item.tier === "BUNDLE" || item.tier === target
    )
  ) {
    return true;
  }
  const storage = getSafeStorage();
  if (storage && target === "CB") {
    const legacy = storage.getItem(STORAGE_CB_PRO_KEY);
    if (legacy && validateLicenseKeyFormat(legacy)) {
      const parsed = parseLicenseKey(legacy);
      return parsed.unlocks.includes("CB");
    }
  }
  return false;
}

export function getActiveLicenseForTier(tier) {
  const target = String(tier || "CB").toUpperCase();
  const licenses = getStoredLicenses();
  const found = licenses.find((item) =>
    Array.isArray(item.unlocks)
      ? item.unlocks.includes(target)
      : item.tier === "BUNDLE" || item.tier === target
  );
  if (found) return found;

  const storage = getSafeStorage();
  if (storage && target === "CB") {
    const legacy = storage.getItem(STORAGE_CB_PRO_KEY);
    if (legacy && validateLicenseKeyFormat(legacy)) {
      const parsed = parseLicenseKey(legacy);
      if (parsed.unlocks.includes("CB")) {
        return { key: parsed.key, tier: parsed.tier, unlocks: parsed.unlocks };
      }
    }
  }
  return null;
}

/* ============================================================================
 * Interactive Checkout Modal Controller (Browser Only)
 * ========================================================================== */

async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const input = document.createElement("textarea");
    input.value = text;
    input.style.position = "fixed";
    input.style.opacity = "0";
    document.body.appendChild(input);
    input.select();
    document.execCommand("copy");
    input.remove();
  }
  if (btn) {
    const orig = btn.textContent;
    btn.textContent = "Copied!";
    btn.classList.add("is-copied");
    setTimeout(() => {
      btn.textContent = orig;
      btn.classList.remove("is-copied");
    }, 1800);
  }
}

function ensureCheckoutModalElement() {
  let modal = document.getElementById("fsCheckoutModal");
  if (modal) return modal;

  modal = document.createElement("div");
  modal.id = "fsCheckoutModal";
  modal.className = "fs-modal-backdrop";
  modal.hidden = true;
  modal.setAttribute("role", "dialog");
  modal.setAttribute("aria-modal", "true");
  modal.setAttribute("aria-labelledby", "fsCheckoutTitle");

  modal.innerHTML = `
    <div class="fs-modal-panel">
      <div class="fs-modal-header">
        <div>
          <span class="fs-badge fs-badge-accent" id="fsCheckoutSkuBadge">PRO LICENSE</span>
          <h2 id="fsCheckoutTitle" class="fs-modal-title">Checkout</h2>
          <p id="fsCheckoutSubtitle" class="fs-modal-subtitle"></p>
        </div>
        <div class="fs-modal-price-wrap">
          <div class="fs-modal-price" id="fsCheckoutPrice">$15</div>
          <button type="button" class="fs-icon-btn" id="fsCheckoutClose" aria-label="Close checkout">✕</button>
        </div>
      </div>

      <div class="fs-tabs" role="tablist" aria-label="Payment Methods">
        <button type="button" class="fs-tab is-active" data-pay-tab="bep20">USDT (BEP20 Auto)</button>
        <button type="button" class="fs-tab" data-pay-tab="solana">USDC (Solana Auto)</button>
        <button type="button" class="fs-tab" data-pay-tab="trc20">USDT (TRC20)</button>
        <button type="button" class="fs-tab" data-pay-tab="binance">Binance Pay</button>
        <button type="button" class="fs-tab" data-pay-tab="paypal">PayPal</button>
        <button type="button" class="fs-tab" data-pay-tab="license">Have Key?</button>
      </div>

      <div class="fs-modal-body">
        <!-- BEP20 AUTO VERIFY -->
        <div class="fs-tab-panel is-active" data-pay-panel="bep20">
          <div class="fs-notice fs-notice-info">
            <strong>Instant On-Chain Auto-Verification:</strong> Send exact USDT on <strong>BNB Smart Chain (BEP20)</strong>, then paste your TxHash below to verify directly via BSC RPC and unlock immediately.
          </div>
          <div class="fs-pay-grid">
            <div class="fs-qr-box" id="fsQrBep20"></div>
            <div class="fs-pay-details">
              <div class="fs-field-label">Network &amp; Token</div>
              <div class="fs-mono-chip">BNB Smart Chain (BEP20 / Chain ID 56) · USDT</div>
              <div class="fs-field-label">Official Receiving Address</div>
              <div class="fs-copy-row">
                <code class="fs-code-val" id="fsBep20Addr">${OFFICIAL_CHANNELS.usdtBep20}</code>
                <button type="button" class="fs-btn fs-btn-sm fs-btn-secondary" data-copy-val="${OFFICIAL_CHANNELS.usdtBep20}">Copy</button>
              </div>
              <div class="fs-field-label">Amount to Send</div>
              <div class="fs-mono-chip" id="fsBep20Amount">15.00 USDT</div>
            </div>
          </div>
          <div class="fs-verify-box">
            <label for="fsBscTxHash" class="fs-field-label">Paste BSC Transaction Hash (0x...)</label>
            <div class="fs-input-row">
              <input id="fsBscTxHash" type="text" class="fs-input" placeholder="0x... (64 hex characters)" spellcheck="false" autocomplete="off">
              <button type="button" class="fs-btn fs-btn-primary" id="fsVerifyBscBtn">Verify On-Chain &amp; Unlock</button>
            </div>
            <div id="fsVerifyStatus" class="fs-status-msg" aria-live="polite"></div>
          </div>
        </div>

        <!-- SOLANA USDC AUTO VERIFY -->
        <div class="fs-tab-panel" data-pay-panel="solana">
          <div class="fs-notice fs-notice-info">
            <strong>Instant Solana Auto-Verification:</strong> Send exact <strong>USDC (SPL)</strong> on <strong>Solana Mainnet</strong>, then paste your Transaction Signature below to verify via Solana RPC and unlock immediately.
          </div>
          <div class="fs-pay-grid">
            <div class="fs-qr-box" id="fsQrSolana"></div>
            <div class="fs-pay-details">
              <div class="fs-field-label">Network &amp; Token</div>
              <div class="fs-mono-chip">Solana Mainnet · SPL USDC (${OFFICIAL_CHANNELS.solanaUsdcMint.slice(0, 6)}...)</div>
              <div class="fs-field-label">Official Solana Address</div>
              <div class="fs-copy-row">
                <code class="fs-code-val" id="fsSolanaAddr">${OFFICIAL_CHANNELS.solanaUsdc}</code>
                <button type="button" class="fs-btn fs-btn-sm fs-btn-secondary" data-copy-val="${OFFICIAL_CHANNELS.solanaUsdc}">Copy</button>
              </div>
              <div class="fs-field-label">Amount to Send</div>
              <div class="fs-mono-chip" id="fsSolanaAmount">15.00 USDC</div>
            </div>
          </div>
          <div class="fs-verify-box">
            <label for="fsSolTxSig" class="fs-field-label">Paste Solana Transaction Signature (Base58)</label>
            <div class="fs-input-row">
              <input id="fsSolTxSig" type="text" class="fs-input" placeholder="5x... (Solana tx signature)" spellcheck="false" autocomplete="off">
              <button type="button" class="fs-btn fs-btn-primary" id="fsVerifySolBtn">Verify Solana Tx &amp; Unlock</button>
            </div>
            <div id="fsVerifySolStatus" class="fs-status-msg" aria-live="polite"></div>
          </div>
        </div>

        <!-- TRC20 -->
        <div class="fs-tab-panel" data-pay-panel="trc20">
          <div class="fs-notice">
            Send exact USDT via <strong>TRON (TRC20)</strong> network, then submit your TxHash via email for manual key issuance (usually within minutes).
          </div>
          <div class="fs-pay-grid">
            <div class="fs-qr-box" id="fsQrTrc20"></div>
            <div class="fs-pay-details">
              <div class="fs-field-label">Network</div>
              <div class="fs-mono-chip">TRON (TRC20) · USDT</div>
              <div class="fs-field-label">Official TRC20 Address</div>
              <div class="fs-copy-row">
                <code class="fs-code-val" id="fsTrc20Addr">${OFFICIAL_CHANNELS.usdtTrc20}</code>
                <button type="button" class="fs-btn fs-btn-sm fs-btn-secondary" data-copy-val="${OFFICIAL_CHANNELS.usdtTrc20}">Copy</button>
              </div>
              <div class="fs-field-label">Amount to Send</div>
              <div class="fs-mono-chip" id="fsTrc20Amount">15.00 USDT</div>
            </div>
          </div>
          <div class="fs-verify-box">
            <label for="fsTrc20TxInput" class="fs-field-label">TRON TxHash &amp; Your Delivery Email (optional)</label>
            <div class="fs-input-row">
              <input id="fsTrc20TxInput" type="text" class="fs-input" placeholder="Paste TRON TxHash">
              <input id="fsTrc20EmailInput" type="email" class="fs-input" placeholder="your@email.com">
            </div>
            <div class="fs-actions-end">
              <a id="fsTrc20Mailto" class="fs-btn fs-btn-primary" href="#">Email Receipt to ${OFFICIAL_CHANNELS.supportEmail}</a>
            </div>
          </div>
        </div>

        <!-- BINANCE PAY -->
        <div class="fs-tab-panel" data-pay-panel="binance">
          <div class="fs-notice">
            Zero-fee internal transfer via <strong>Binance Pay / Internal Transfer</strong>. Send USDT using our Binance UID below, then email your Order ID.
          </div>
          <div class="fs-pay-grid">
            <div class="fs-qr-box" id="fsQrBinance"></div>
            <div class="fs-pay-details">
              <div class="fs-field-label">Binance UID</div>
              <div class="fs-copy-row">
                <code class="fs-code-val">${OFFICIAL_CHANNELS.binanceUid}</code>
                <button type="button" class="fs-btn fs-btn-sm fs-btn-secondary" data-copy-val="${OFFICIAL_CHANNELS.binanceUid}">Copy UID</button>
              </div>
              <div class="fs-field-label">Account Nickname</div>
              <div class="fs-mono-chip">${OFFICIAL_CHANNELS.binanceNickname}</div>
              <div class="fs-field-label">Amount to Send</div>
              <div class="fs-mono-chip" id="fsBinanceAmount">15.00 USDT</div>
            </div>
          </div>
          <div class="fs-verify-box">
            <label for="fsBinanceOrderInput" class="fs-field-label">Binance Order ID &amp; Delivery Email</label>
            <div class="fs-input-row">
              <input id="fsBinanceOrderInput" type="text" class="fs-input" placeholder="Paste Binance Pay Order ID">
              <input id="fsBinanceEmailInput" type="email" class="fs-input" placeholder="your@email.com">
            </div>
            <div class="fs-actions-end">
              <a id="fsBinanceMailto" class="fs-btn fs-btn-primary" href="#">Email Order ID to ${OFFICIAL_CHANNELS.supportEmail}</a>
            </div>
          </div>
        </div>

        <!-- PAYPAL DIRECT -->
        <div class="fs-tab-panel" data-pay-panel="paypal">
          <div class="fs-notice">
            Pay securely via official <strong>PayPal.com</strong> checkout to <code>${OFFICIAL_CHANNELS.paypalEmail}</code>. After paying, email your PayPal Transaction ID to receive your license key.
          </div>
          <div class="fs-paypal-card">
            <div>
              <div class="fs-field-label">PayPal Merchant Account</div>
              <div class="fs-mono-chip">${OFFICIAL_CHANNELS.paypalEmail}</div>
            </div>
            <a id="fsPaypalCheckoutBtn" class="fs-btn fs-btn-primary fs-btn-lg" href="#" target="_blank" rel="noopener noreferrer">
              Continue to PayPal Checkout
            </a>
          </div>
          <div class="fs-verify-box">
            <label for="fsPaypalTxInput" class="fs-field-label">After Paying: Send PayPal Transaction ID</label>
            <div class="fs-input-row">
              <input id="fsPaypalTxInput" type="text" class="fs-input" placeholder="PayPal Transaction / Receipt ID">
              <input id="fsPaypalEmailInput" type="email" class="fs-input" placeholder="your@email.com">
            </div>
            <div class="fs-actions-end">
              <a id="fsPaypalMailto" class="fs-btn fs-btn-secondary" href="#">Email Receipt to ${OFFICIAL_CHANNELS.supportEmail}</a>
            </div>
          </div>
        </div>

        <!-- LICENSE KEY ACTIVATION -->
        <div class="fs-tab-panel" data-pay-panel="license">
          <div class="fs-notice">
            Already received your <strong>ForgeSuite Pro License Key</strong>? Paste it below to unlock instantly in this browser.
          </div>
          <div class="fs-verify-box">
            <label for="fsManualKeyInput" class="fs-field-label">License Key</label>
            <div class="fs-input-row">
              <input id="fsManualKeyInput" type="text" class="fs-input" placeholder="FS-PRO-CB-XXXXXXXX-XXXX" spellcheck="false" autocomplete="off">
              <button type="button" class="fs-btn fs-btn-primary" id="fsActivateKeyBtn">Activate Key</button>
            </div>
            <div id="fsKeyStatus" class="fs-status-msg" aria-live="polite"></div>
          </div>
        </div>

        <!-- UNLOCKED CONFIRMATION BANNER -->
        <div id="fsUnlockSuccess" class="fs-unlock-banner" hidden>
          <div class="fs-unlock-head">
            <span class="fs-badge fs-badge-success">VERIFIED &amp; ACTIVATED</span>
            <h3 id="fsUnlockTitle">Pro License Unlocked!</h3>
          </div>
          <p id="fsUnlockDesc"></p>
          <div class="fs-copy-row">
            <code class="fs-code-val" id="fsUnlockedKeyDisplay"></code>
            <button type="button" class="fs-btn fs-btn-sm fs-btn-secondary" id="fsCopyUnlockedKey">Copy Key</button>
          </div>
          <div class="fs-unlock-actions">
            <a id="fsLaunchUnlockedBtn" class="fs-btn fs-btn-primary" href="cryptobill.html">Open CryptoBill Forge Pro</a>
            <button type="button" class="fs-btn fs-btn-secondary" id="fsDownloadReceiptBtn">Save License Receipt (.json)</button>
            <a id="fsPostUnlockMailto" class="fs-btn fs-btn-ghost" href="#">Request Desktop/Extension Package</a>
          </div>
        </div>
      </div>
    </div>
  `;

  document.body.appendChild(modal);
  return modal;
}

/**
 * Opens the interactive ForgeSuite checkout modal for a given SKU ('CB'|'AS'|'WL'|'BUNDLE').
 * @param {string} sku
 * @param {{ initialTab?: string, onUnlocked?: (record: object) => void }} [options]
 */
export function openCheckoutModal(sku = "CB", options = {}) {
  if (typeof document === "undefined") return;
  const product = PRODUCTS[String(sku || "CB").toUpperCase()] || PRODUCTS.CB;
  const modal = ensureCheckoutModalElement();

  // Populate product details
  modal.dataset.activeSku = product.sku;
  modal.querySelector("#fsCheckoutSkuBadge").textContent = `${product.sku} · ${product.billing.toUpperCase()}`;
  modal.querySelector("#fsCheckoutTitle").textContent = product.name;
  modal.querySelector("#fsCheckoutSubtitle").textContent = product.tagline;
  modal.querySelector("#fsCheckoutPrice").textContent = `$${product.priceUsd}`;
  modal.querySelector("#fsBep20Amount").textContent = `${product.priceUsd.toFixed(2)} USDT`;
  modal.querySelector("#fsSolanaAmount").textContent = `${product.priceUsd.toFixed(2)} USDC`;
  modal.querySelector("#fsTrc20Amount").textContent = `${product.priceUsd.toFixed(2)} USDT`;
  modal.querySelector("#fsBinanceAmount").textContent = `${product.priceUsd.toFixed(2)} USDT`;

  // Render offline QR codes
  modal.querySelector("#fsQrBep20").innerHTML = renderQrSvg(OFFICIAL_CHANNELS.usdtBep20, {
    size: 136,
    margin: 2,
    label: "USDT BEP20 Address QR",
  });
  modal.querySelector("#fsQrSolana").innerHTML = renderQrSvg(OFFICIAL_CHANNELS.solanaUsdc, {
    size: 136,
    margin: 2,
    label: "Solana USDC Address QR",
  });
  modal.querySelector("#fsQrTrc20").innerHTML = renderQrSvg(OFFICIAL_CHANNELS.usdtTrc20, {
    size: 136,
    margin: 2,
    label: "USDT TRC20 Address QR",
  });
  modal.querySelector("#fsQrBinance").innerHTML = renderQrSvg(
    `BinanceUID:${OFFICIAL_CHANNELS.binanceUid}`,
    { size: 136, margin: 2, label: "Binance Pay UID QR" }
  );

  // PayPal direct link
  const paypalBtn = modal.querySelector("#fsPaypalCheckoutBtn");
  paypalBtn.href = buildPaypalCheckoutUrl({
    itemName: `${product.name} (${product.billing})`,
    amountUsd: product.priceUsd,
    sku: product.sku,
  });
  paypalBtn.textContent = `Pay $${product.priceUsd.toFixed(2)} via Official PayPal`;

  // Reset status banners
  const verifyStatus = modal.querySelector("#fsVerifyStatus");
  const verifySolStatus = modal.querySelector("#fsVerifySolStatus");
  const keyStatus = modal.querySelector("#fsKeyStatus");
  const unlockBox = modal.querySelector("#fsUnlockSuccess");
  verifyStatus.textContent = "";
  verifyStatus.className = "fs-status-msg";
  if (verifySolStatus) {
    verifySolStatus.textContent = "";
    verifySolStatus.className = "fs-status-msg";
  }
  keyStatus.textContent = "";
  keyStatus.className = "fs-status-msg";
  unlockBox.hidden = true;

  // Dynamic mailto updaters
  const syncMailtos = () => {
    modal.querySelector("#fsTrc20Mailto").href = buildMailtoReceiptUrl({
      productName: product.name,
      sku: product.sku,
      amountUsd: product.priceUsd,
      paymentMethod: "USDT (TRC20)",
      referenceId: modal.querySelector("#fsTrc20TxInput").value.trim(),
      customerEmail: modal.querySelector("#fsTrc20EmailInput").value.trim(),
    });
    modal.querySelector("#fsBinanceMailto").href = buildMailtoReceiptUrl({
      productName: product.name,
      sku: product.sku,
      amountUsd: product.priceUsd,
      paymentMethod: `Binance Pay (UID ${OFFICIAL_CHANNELS.binanceUid})`,
      referenceId: modal.querySelector("#fsBinanceOrderInput").value.trim(),
      customerEmail: modal.querySelector("#fsBinanceEmailInput").value.trim(),
    });
    modal.querySelector("#fsPaypalMailto").href = buildMailtoReceiptUrl({
      productName: product.name,
      sku: product.sku,
      amountUsd: product.priceUsd,
      paymentMethod: `PayPal (${OFFICIAL_CHANNELS.paypalEmail})`,
      referenceId: modal.querySelector("#fsPaypalTxInput").value.trim(),
      customerEmail: modal.querySelector("#fsPaypalEmailInput").value.trim(),
    });
  };
  syncMailtos();

  const showUnlocked = (record) => {
    unlockBox.hidden = false;
    modal.querySelector("#fsUnlockTitle").textContent = `${product.name} Activated!`;
    modal.querySelector("#fsUnlockDesc").textContent = product.deliveryHint;
    modal.querySelector("#fsUnlockedKeyDisplay").textContent = record.key;
    modal.querySelector("#fsCopyUnlockedKey").onclick = (e) => copyText(record.key, e.currentTarget);

    const launchBtn = modal.querySelector("#fsLaunchUnlockedBtn");
    if (product.sku === "CB" || product.sku === "BUNDLE") {
      launchBtn.href = "cryptobill.html";
      launchBtn.textContent = "Launch CryptoBill Forge Pro →";
      launchBtn.removeAttribute("target");
    } else {
      launchBtn.href = product.repoUrl;
      launchBtn.textContent = `Open ${product.name} Repo →`;
      launchBtn.setAttribute("target", "_blank");
      launchBtn.setAttribute("rel", "noopener noreferrer");
    }

    modal.querySelector("#fsPostUnlockMailto").href = buildMailtoReceiptUrl({
      productName: product.name,
      sku: product.sku,
      amountUsd: product.priceUsd,
      paymentMethod: record.token || "USDT-BEP20",
      referenceId: `${record.txHash || record.key} | Key: ${record.key}`,
    });

    modal.querySelector("#fsDownloadReceiptBtn").onclick = () => {
      const receiptBlob = new Blob(
        [
          JSON.stringify(
            {
              suite: "ForgeSuite Studio",
              product: product.name,
              sku: product.sku,
              licenseKey: record.key,
              tier: record.tier,
              unlocks: record.unlocks,
              txHash: record.txHash || null,
              token: record.token || null,
              verifiedAt: record.verifiedAt || new Date().toISOString(),
              support: OFFICIAL_CHANNELS.supportEmail,
            },
            null,
            2
          ),
        ],
        { type: "application/json" }
      );
      const url = URL.createObjectURL(receiptBlob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `forgesuite-license-${record.tier.toLowerCase()}.json`;
      a.click();
      URL.revokeObjectURL(url);
    };

    if (typeof options.onUnlocked === "function") {
      options.onUnlocked(record);
    }
    window.dispatchEvent(new CustomEvent("forgesuite:license-updated", { detail: record }));
  };

  // Switch tab helper
  const activateTab = (tabName) => {
    modal.querySelectorAll("[data-pay-tab]").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.payTab === tabName);
    });
    modal.querySelectorAll("[data-pay-panel]").forEach((panel) => {
      panel.classList.toggle("is-active", panel.dataset.payPanel === tabName);
    });
  };
  activateTab(options.initialTab || "bep20");

  // Bind one-time listeners on modal
  if (!modal.dataset.bound) {
    modal.dataset.bound = "1";

    modal.querySelector("#fsCheckoutClose").addEventListener("click", () => {
      modal.hidden = true;
    });
    modal.addEventListener("click", (e) => {
      if (e.target === modal) modal.hidden = true;
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !modal.hidden) modal.hidden = true;
    });

    modal.querySelectorAll("[data-pay-tab]").forEach((btn) => {
      btn.addEventListener("click", () => activateTab(btn.dataset.payTab));
    });

    modal.querySelectorAll("[data-copy-val]").forEach((btn) => {
      btn.addEventListener("click", () => copyText(btn.dataset.copyVal, btn));
    });

    [
      "#fsTrc20TxInput",
      "#fsTrc20EmailInput",
      "#fsBinanceOrderInput",
      "#fsBinanceEmailInput",
      "#fsPaypalTxInput",
      "#fsPaypalEmailInput",
    ].forEach((sel) => {
      modal.querySelector(sel).addEventListener("input", () => {
        const currentSku = modal.dataset.activeSku || "CB";
        const activeProduct = PRODUCTS[currentSku] || PRODUCTS.CB;
        modal.querySelector("#fsTrc20Mailto").href = buildMailtoReceiptUrl({
          productName: activeProduct.name,
          sku: activeProduct.sku,
          amountUsd: activeProduct.priceUsd,
          paymentMethod: "USDT (TRC20)",
          referenceId: modal.querySelector("#fsTrc20TxInput").value.trim(),
          customerEmail: modal.querySelector("#fsTrc20EmailInput").value.trim(),
        });
        modal.querySelector("#fsBinanceMailto").href = buildMailtoReceiptUrl({
          productName: activeProduct.name,
          sku: activeProduct.sku,
          amountUsd: activeProduct.priceUsd,
          paymentMethod: `Binance Pay (UID ${OFFICIAL_CHANNELS.binanceUid})`,
          referenceId: modal.querySelector("#fsBinanceOrderInput").value.trim(),
          customerEmail: modal.querySelector("#fsBinanceEmailInput").value.trim(),
        });
        modal.querySelector("#fsPaypalMailto").href = buildMailtoReceiptUrl({
          productName: activeProduct.name,
          sku: activeProduct.sku,
          amountUsd: activeProduct.priceUsd,
          paymentMethod: `PayPal (${OFFICIAL_CHANNELS.paypalEmail})`,
          referenceId: modal.querySelector("#fsPaypalTxInput").value.trim(),
          customerEmail: modal.querySelector("#fsPaypalEmailInput").value.trim(),
        });
      });
    });

    modal.querySelector("#fsVerifyBscBtn").addEventListener("click", async () => {
      const currentSku = modal.dataset.activeSku || "CB";
      const activeProduct = PRODUCTS[currentSku] || PRODUCTS.CB;
      const txHash = modal.querySelector("#fsBscTxHash").value.trim();
      const statusEl = modal.querySelector("#fsVerifyStatus");
      const btn = modal.querySelector("#fsVerifyBscBtn");

      btn.disabled = true;
      btn.textContent = "Verifying on BSC...";
      statusEl.className = "fs-status-msg is-loading";
      statusEl.textContent = "Querying public BSC RPC nodes for Transfer receipt...";

      const result = await verifyBscUsdtTxOnChain(txHash, activeProduct.priceUsd, {
        tier: activeProduct.sku,
      });

      btn.disabled = false;
      btn.textContent = "Verify On-Chain & Unlock";

      if (result.verified) {
        statusEl.className = "fs-status-msg is-success";
        statusEl.textContent = `Confirmed ${result.amountUsd.toFixed(2)} USDT-BEP20! License issued.`;
        const saved = saveVerifiedLicense({
          key: result.licenseKey,
          txHash: result.txHash,
          token: result.token,
          amountUsd: result.amountUsd,
        });
        if (modal._onShowUnlocked) modal._onShowUnlocked(saved);
      } else {
        statusEl.className = "fs-status-msg is-error";
        statusEl.textContent = result.reason;
      }
    });

    modal.querySelector("#fsVerifySolBtn").addEventListener("click", async () => {
      const currentSku = modal.dataset.activeSku || "CB";
      const activeProduct = PRODUCTS[currentSku] || PRODUCTS.CB;
      const sig = modal.querySelector("#fsSolTxSig").value.trim();
      const statusEl = modal.querySelector("#fsVerifySolStatus");
      const btn = modal.querySelector("#fsVerifySolBtn");

      btn.disabled = true;
      btn.textContent = "Verifying on Solana...";
      statusEl.className = "fs-status-msg is-loading";
      statusEl.textContent = "Querying Solana RPC for SPL USDC transfer...";

      const result = await verifySolanaUsdcTxOnChain(sig, activeProduct.priceUsd, {
        tier: activeProduct.sku,
      });

      btn.disabled = false;
      btn.textContent = "Verify Solana Tx & Unlock";

      if (result.verified) {
        statusEl.className = "fs-status-msg is-success";
        statusEl.textContent = `Confirmed ${result.amountUsd.toFixed(2)} USDC-SOLANA! License issued.`;
        const saved = saveVerifiedLicense({
          key: result.licenseKey,
          txHash: result.txHash,
          token: result.token,
          amountUsd: result.amountUsd,
        });
        if (modal._onShowUnlocked) modal._onShowUnlocked(saved);
      } else {
        statusEl.className = "fs-status-msg is-error";
        statusEl.textContent = result.reason;
      }
    });

    modal.querySelector("#fsActivateKeyBtn").addEventListener("click", () => {
      const inputVal = modal.querySelector("#fsManualKeyInput").value;
      const statusEl = modal.querySelector("#fsKeyStatus");
      const res = activateLicenseKey(inputVal);
      if (res.ok) {
        statusEl.className = "fs-status-msg is-success";
        statusEl.textContent = `Activated ${res.tier} Pro license!`;
        if (modal._onShowUnlocked) modal._onShowUnlocked(res.saved);
      } else {
        statusEl.className = "fs-status-msg is-error";
        statusEl.textContent = res.reason;
      }
    });
  }

  modal._onShowUnlocked = showUnlocked;

  // If user already holds an active license for this SKU, show it conveniently
  const existing = getActiveLicenseForTier(product.sku);
  if (existing && options.initialTab === "license") {
    showUnlocked(existing);
  }

  modal.hidden = false;
}

/**
 * Binds click listeners to any elements carrying [data-checkout-sku].
 * @param {{ onUnlocked?: (record: object) => void }} [options]
 */
export function bindCheckoutTriggers(options = {}) {
  if (typeof document === "undefined") return;
  document.querySelectorAll("[data-checkout-sku]").forEach((el) => {
    if (el.dataset.checkoutBound) return;
    el.dataset.checkoutBound = "1";
    el.addEventListener("click", (e) => {
      e.preventDefault();
      const sku = el.dataset.checkoutSku || "CB";
      const tab = el.dataset.checkoutTab || "bep20";
      openCheckoutModal(sku, { initialTab: tab, onUnlocked: options.onUnlocked });
    });
  });
}
