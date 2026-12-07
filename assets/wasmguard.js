import { validateLicenseKeyFormat } from "./checkout.js";

export function isWasmGuardPro(rawKey) {
  if (!rawKey || typeof rawKey !== "string") return false;
  const upper = rawKey.trim().toUpperCase();
  if (!validateLicenseKeyFormat(upper)) return false;
  return upper.startsWith("FS-PRO-WA-") || upper.startsWith("FS-PRO-BUNDLE-");
}

const PREOPENED_HOST_ROOT_RE = /(?:--dir\s*=\s*\/(?:\s|$|::)|preopened_dir\s*\(\s*["']\/(?:etc|root|proc|var|)?["'])/i;
const WASM_HOST_CREATE_RE = /(?:Config::new\s*\(|WebAssembly\.instantiate)/i;
const FUEL_OR_EPOCH_CAP_RE = /(?:consume_fuel\s*\(\s*true\s*\)|epoch_interruption\s*\(\s*true\s*\))/i;
const MEMORY_LIMIT_CAP_RE = /(?:StoreLimitsBuilder|memory_size\s*\(|maximum\s*:\s*\d+)/i;
const WILDCARD_WASI_NET_RE = /(?:allowed_outbound_hosts\s*=\s*\[[^\]]*\*[^\]]*\]|inherit_network\s*\(\s*\)|--tcplisten)/i;

export function buildHardenedWasmBlueprintBrowser() {
  return `// allowed_outbound_hosts = ["https://api.acme.io:443"]
use wasmtime::{Config, Engine, Store, StoreLimitsBuilder};
use wasmtime_wasi::WasiCtxBuilder;

pub fn run_plugin() {
    let mut config = Config::new();
    config.consume_fuel(true);
    config.epoch_interruption(true);
    let engine = Engine::new(&config).unwrap();
    let limits = StoreLimitsBuilder::new().memory_size(64 * 1024 * 1024).build();
    let wasi = WasiCtxBuilder::new().preopened_dir("/srv/plugin-jail", "/sandbox").build();
    let mut store = Store::new(&engine, (wasi, limits));
    store.set_fuel(5_000_000).unwrap();
}`;
}

export function auditWasmCodeBrowser(rawText) {
  const raw = String(rawText || "");
  const findings = [];

  if (PREOPENED_HOST_ROOT_RE.test(raw)) {
    findings.push({
      ruleId: "WA_WASI_PREOPENED_HOST_ROOT_FILESYSTEM_ESCAPE",
      severity: "critical",
      title: "WASI runtime preopens host root `/` / `/etc` / `/proc`, letting untrusted `.wasm` plugins read host secrets!",
      remediation: "Mount only an isolated per-tenant sandbox directory (`/srv/plugin-jail` -> `/sandbox`).",
    });
  }

  if (WILDCARD_WASI_NET_RE.test(raw)) {
    findings.push({
      ruleId: "WA_WILDCARD_OUTBOUND_HOSTS_OR_INHERIT_NETWORK_SSRF",
      severity: "critical",
      title: "WASI / Spin guest enables `inherit_network()` or wildcard `allowed_outbound_hosts = ['*://*:*']` SSRF!",
      remediation: "Pin exact HTTPS `allowed_outbound_hosts` and deny raw host sockets to Wasm plugins.",
    });
  }

  if (WASM_HOST_CREATE_RE.test(raw) && !FUEL_OR_EPOCH_CAP_RE.test(raw)) {
    findings.push({
      ruleId: "WA_MISSING_FUEL_OR_EPOCH_CPU_EXECUTION_BOUND",
      severity: "high",
      title: "Wasm `Config::new()` / `instantiate` omits `consume_fuel(true)` or `epoch_interruption(true)` CPU bounds!",
      remediation: "Enable `config.consume_fuel(true)` + `store.set_fuel(...)` and `epoch_interruption(true)`.",
    });
  }

  if (WASM_HOST_CREATE_RE.test(raw) && !MEMORY_LIMIT_CAP_RE.test(raw)) {
    findings.push({
      ruleId: "WA_UNBOUNDED_WASM_LINEAR_MEMORY_GROW_OOM",
      severity: "medium",
      title: "Wasm `Store` / `WebAssembly.Memory` omits `StoreLimitsBuilder::memory_size` / `maximum` page caps!",
      remediation: "Attach `StoreLimitsBuilder::new().memory_size(...)` or `maximum` pages to prevent 4GB `memory.grow` OOMs.",
    });
  }

  const penalty = findings.reduce(
    (sum, f) => sum + (f.severity === "critical" ? 32 : f.severity === "high" ? 20 : 15),
    0
  );
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 95 ? "A+" : score >= 85 ? "A" : score >= 70 ? "B" : score >= 50 ? "C" : "F";
  return {
    score,
    grade,
    findings,
    safeBlueprint: buildHardenedWasmBlueprintBrowser(),
  };
}
