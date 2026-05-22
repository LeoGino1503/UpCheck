/** Catalog module kiểm tra an ninh hợp pháp — chỉ trên domain user sở hữu */

export type ScanCategory =
  | "http"
  | "tls"
  | "injection"
  | "xss_auth"
  | "files"
  | "infrastructure"
  | "api"
  | "threats";

export type ScanTypeId = (typeof SCAN_MODULES)[number]["id"];

export const SCAN_MODULES = [
  // HTTP & Header Security
  { id: "security_headers", category: "http" as const, label: "Security Headers", labelVi: "Security Headers (đầy đủ)" },
  { id: "hsts_strength", category: "http" as const, label: "HSTS Strength", labelVi: "Độ mạnh HSTS" },
  { id: "cookie_security", category: "http" as const, label: "Cookie Security", labelVi: "Bảo mật Cookie" },
  { id: "cors", category: "http" as const, label: "CORS", labelVi: "Cấu hình CORS" },
  { id: "http_methods", category: "http" as const, label: "HTTP Methods", labelVi: "Phương thức HTTP" },
  { id: "info_disclosure", category: "http" as const, label: "Information Disclosure", labelVi: "Lộ thông tin" },
  { id: "waf_detection", category: "http" as const, label: "WAF Detection", labelVi: "Phát hiện WAF" },
  // SSL/TLS
  { id: "ssl_tls", category: "tls" as const, label: "SSL/TLS", labelVi: "SSL/TLS & HTTPS" },
  // Injection
  { id: "sqli_probe", category: "injection" as const, label: "SQL Injection", labelVi: "SQL Injection" },
  { id: "nosql_probe", category: "injection" as const, label: "NoSQL Injection", labelVi: "NoSQL Injection" },
  { id: "ssti_probe", category: "injection" as const, label: "SSTI", labelVi: "Server-Side Template Injection" },
  { id: "cmd_injection_probe", category: "injection" as const, label: "Command Injection", labelVi: "Command Injection" },
  { id: "ssrf_probe", category: "injection" as const, label: "SSRF", labelVi: "Server-Side Request Forgery (SSRF)" },
  // XSS & CSRF
  { id: "xss_reflected", category: "xss_auth" as const, label: "Reflected XSS", labelVi: "Cross-Site Scripting (XSS)" },
  { id: "xss_dom_hints", category: "xss_auth" as const, label: "DOM XSS Hints", labelVi: "DOM XSS" },
  { id: "csrf", category: "xss_auth" as const, label: "CSRF", labelVi: "CSRF Protection" },
  // Files
  { id: "sensitive_files", category: "files" as const, label: "Sensitive Files", labelVi: "File nhạy cảm" },
  { id: "path_traversal_probe", category: "files" as const, label: "Path Traversal", labelVi: "Path Traversal" },
  // Infrastructure
  { id: "dns_security", category: "infrastructure" as const, label: "DNS Security", labelVi: "DNS Security" },
  { id: "subdomain_enum", category: "infrastructure" as const, label: "Subdomain Enum", labelVi: "Subdomain phổ biến" },
  { id: "open_ports_light", category: "infrastructure" as const, label: "Open Ports", labelVi: "Port phổ biến" },
  { id: "k8s_misconfig", category: "infrastructure" as const, label: "K8s Misconfig", labelVi: "Container / Kubernetes misconfiguration" },
  // API
  { id: "api_discovery", category: "api" as const, label: "API Discovery", labelVi: "Lộ API/Swagger" },
  { id: "rate_limit", category: "api" as const, label: "Rate Limit", labelVi: "Rate limiting" },
  { id: "ddos_resilience", category: "api" as const, label: "DDoS Resilience", labelVi: "DDoS — khả năng chịu tải" },
  // Advanced threats (mô phỏng)
  { id: "phishing_social", category: "threats" as const, label: "Phishing & Social Engineering", labelVi: "Phishing & Social Engineering" },
  { id: "oauth_mfa_surface", category: "threats" as const, label: "OAuth & MFA Fatigue", labelVi: "OAuth consent giả · MFA fatigue" },
  { id: "credential_stuffing", category: "threats" as const, label: "Credential Stuffing", labelVi: "Credential stuffing" },
  { id: "supply_chain_risk", category: "threats" as const, label: "Supply Chain", labelVi: "Supply chain attack" },
  { id: "ransomware_indicators", category: "threats" as const, label: "Ransomware Indicators", labelVi: "Ransomware — backup & exposure" },
  { id: "rce_probe", category: "threats" as const, label: "Remote Code Execution", labelVi: "Remote Code Execution (RCE)" },
  { id: "prompt_injection_ai", category: "threats" as const, label: "Prompt Injection", labelVi: "Prompt injection (AI/LLM)" },
  { id: "data_poisoning_ai", category: "threats" as const, label: "Data Poisoning", labelVi: "Model / data poisoning" },
  { id: "api_key_leakage", category: "threats" as const, label: "API Key Leakage", labelVi: "API key leakage (GitHub/logs)" },
  { id: "privilege_escalation", category: "threats" as const, label: "Privilege Escalation", labelVi: "Privilege escalation" },
  { id: "zero_day_posture", category: "threats" as const, label: "Zero-Day Posture", labelVi: "Zero-day exploitation posture" },
] as const;

export const SCAN_TYPE_IDS = SCAN_MODULES.map((m) => m.id);

/** Alias tương thích phiên bản cũ */
export const SCAN_TYPE_ALIASES: Record<string, ScanTypeId> = {
  headers: "security_headers",
  ssl: "ssl_tls",
  xss_probe: "xss_reflected",
  dns: "dns_security",
};

export function normalizeScanTypes(types: string[]): ScanTypeId[] {
  const valid = new Set(SCAN_TYPE_IDS);
  const out = new Set<ScanTypeId>();
  for (const t of types) {
    const mapped = (SCAN_TYPE_ALIASES[t] ?? t) as ScanTypeId;
    if (valid.has(mapped)) out.add(mapped);
  }
  return [...out];
}

export const SCAN_PRESETS = {
  quick: [
    "security_headers",
    "ssl_tls",
    "sqli_probe",
    "xss_reflected",
    "credential_stuffing",
    "api_key_leakage",
    "rate_limit",
  ] as ScanTypeId[],
  standard: [
    "security_headers",
    "hsts_strength",
    "cookie_security",
    "cors",
    "ssl_tls",
    "sqli_probe",
    "nosql_probe",
    "ssrf_probe",
    "xss_reflected",
    "sensitive_files",
    "dns_security",
    "rate_limit",
    "credential_stuffing",
    "supply_chain_risk",
    "api_key_leakage",
    "ddos_resilience",
  ] as ScanTypeId[],
  full: SCAN_TYPE_IDS,
  threats: [
    "phishing_social",
    "oauth_mfa_surface",
    "credential_stuffing",
    "supply_chain_risk",
    "ransomware_indicators",
    "ddos_resilience",
    "rce_probe",
    "ssrf_probe",
    "k8s_misconfig",
    "prompt_injection_ai",
    "data_poisoning_ai",
    "api_key_leakage",
    "privilege_escalation",
    "zero_day_posture",
    "sqli_probe",
    "nosql_probe",
    "xss_reflected",
  ] as ScanTypeId[],
} as const;

export const CATEGORY_LABELS: Record<ScanCategory, string> = {
  http: "HTTP & Header Security",
  tls: "SSL/TLS",
  injection: "Injection & SSRF",
  xss_auth: "XSS & CSRF",
  files: "Sensitive Files & Upload",
  infrastructure: "DNS, Ports & Cloud",
  api: "API & Availability",
  threats: "Threat Intelligence (mô phỏng)",
};

export function getModulesByCategory() {
  const map = new Map<ScanCategory, (typeof SCAN_MODULES)[number][]>();
  for (const m of SCAN_MODULES) {
    const list = map.get(m.category) ?? [];
    list.push(m);
    map.set(m.category, list);
  }
  return map;
}

export const SCAN_MODULE_COUNT = SCAN_MODULES.length;
