import type { ScanTypeId } from "../../lib/scan-catalog.js";
import type { ScanModuleResult, ScanSummary, SeverityCounts } from "./types.js";
import * as http from "./modules/http.js";
import * as tls from "./modules/tls.js";
import * as injection from "./modules/injection.js";
import * as xssAuth from "./modules/xss-auth.js";
import * as filesInfra from "./modules/files-infra.js";
import * as api from "./modules/api.js";
import * as threats from "./modules/advanced-threats.js";

type Runner = (baseUrl: string, domain: string) => Promise<ScanModuleResult>;

const REGISTRY: Record<ScanTypeId, Runner> = {
  security_headers: (b) => http.scanSecurityHeaders(b),
  hsts_strength: (b) => http.scanHstsStrength(b),
  cookie_security: (b) => http.scanCookieSecurity(b),
  cors: (b) => http.scanCors(b),
  http_methods: (b) => http.scanHttpMethods(b),
  info_disclosure: (b) => http.scanInfoDisclosure(b),
  waf_detection: (b) => http.scanWafDetection(b),
  ssl_tls: (b) => tls.scanSslTls(b),
  sqli_probe: (b) => injection.scanSqliProbe(b),
  nosql_probe: (b) => injection.scanNosqlProbe(b),
  ssti_probe: (b) => injection.scanSstiProbe(b),
  cmd_injection_probe: (b) => injection.scanCmdInjectionProbe(b),
  ssrf_probe: (b) => threats.scanSsrfProbe(b),
  xss_reflected: (b) => xssAuth.scanXssReflected(b),
  xss_dom_hints: (b) => xssAuth.scanXssDomHints(b),
  csrf: (b) => xssAuth.scanCsrf(b),
  sensitive_files: (b) => filesInfra.scanSensitiveFiles(b),
  path_traversal_probe: (b) => filesInfra.scanPathTraversalProbe(b),
  dns_security: (_, d) => filesInfra.scanDnsSecurity(d),
  subdomain_enum: (_, d) => filesInfra.scanSubdomainEnum(d),
  open_ports_light: (_, d) => filesInfra.scanOpenPortsLight(d),
  k8s_misconfig: (b) => threats.scanK8sMisconfig(b),
  api_discovery: (b) => api.scanApiDiscovery(b),
  rate_limit: (b) => api.scanRateLimit(b),
  ddos_resilience: (b) => threats.scanDdosResilience(b),
  phishing_social: (b) => threats.scanPhishingSocial(b),
  oauth_mfa_surface: (b) => threats.scanOAuthMfaSurface(b),
  credential_stuffing: (b) => threats.scanCredentialStuffing(b),
  supply_chain_risk: (b) => threats.scanSupplyChainRisk(b),
  ransomware_indicators: (b) => threats.scanRansomwareIndicators(b),
  rce_probe: (b) => threats.scanRceProbe(b),
  prompt_injection_ai: (b) => threats.scanPromptInjectionAi(b),
  data_poisoning_ai: (b) => threats.scanDataPoisoningAi(b),
  api_key_leakage: (b) => threats.scanApiKeyLeakage(b),
  privilege_escalation: (b) => threats.scanPrivilegeEscalation(b),
  zero_day_posture: (b) => threats.scanZeroDayPosture(b),
};

const SEVERITY_WEIGHT = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 3,
  info: 0,
} as const;

export function computeRiskSummary(modules: ScanModuleResult[]): ScanSummary {
  const severityCounts: SeverityCounts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  let penalty = 0;
  for (const m of modules) {
    for (const f of m.findings) {
      const key = f.severity in severityCounts ? f.severity : "info";
      severityCounts[key as keyof SeverityCounts]++;
      penalty += SEVERITY_WEIGHT[key as keyof typeof SEVERITY_WEIGHT] ?? 0;
    }
  }

  const riskScore = Math.min(100, penalty);
  const securityScore = Math.max(0, 100 - riskScore);

  return { modules, riskScore, securityScore, severityCounts };
}

export async function runSecurityScan(
  baseUrl: string,
  domain: string,
  types: ScanTypeId[]
): Promise<ScanSummary> {
  const modules: ScanModuleResult[] = [];

  for (const type of types) {
    const run = REGISTRY[type];
    if (run) modules.push(await run(baseUrl, domain));
  }

  return computeRiskSummary(modules);
}

// Re-export types for consumers
export type { ScanType, Finding, ScanModuleResult } from "./types.js";
export type { ScanTypeId };
