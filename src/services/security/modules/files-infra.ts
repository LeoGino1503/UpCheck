import { createConnection } from "net";
import { finding, result, safeFetch } from "../helpers.js";
import type { ScanModuleResult } from "../types.js";

const SENSITIVE_PATHS = [
  "/.env",
  "/.git/config",
  "/.git/HEAD",
  "/backup.zip",
  "/db.sql",
  "/phpinfo.php",
  "/.well-known/security.txt",
  "/robots.txt",
  "/sitemap.xml",
];

export async function scanSensitiveFiles(baseUrl: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const base = baseUrl.replace(/\/$/, "");
  for (const path of SENSITIVE_PATHS) {
    const url = `${base}${path}`;
    const res = await safeFetch(url);
    if (!res || res.status === 404 || res.status === 403) continue;
    if (res.status === 200) {
      const sev =
        path.includes(".env") || path.includes(".git") || path.includes("db.sql")
          ? "critical"
          : path.includes("backup")
            ? "high"
            : "medium";
      findings.push(
        finding("sensitive_files", sev, `File exposed: ${path}`, `HTTP ${res.status}`, {
          evidence: { url },
          remediation: "Chặn truy cập, xóa file khỏi web root.",
        })
      );
    }
  }
  if (findings.length === 0)
    findings.push(finding("sensitive_files", "info", "Sensitive paths", "Không thấy file nhạy cảm phổ biến public."));
  return result("sensitive_files", start, findings);
}

export async function scanPathTraversalProbe(baseUrl: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const payloads = ["../../../etc/passwd", "..%2f..%2fetc/passwd", "....//....//etc/passwd"];
  for (const p of payloads) {
    const url = `${baseUrl}${baseUrl.includes("?") ? "&" : "?"}file=${encodeURIComponent(p)}`;
    const res = await safeFetch(url);
    if (!res) continue;
    const body = await res.text().catch(() => "");
    if (/root:.*:0:0:/.test(body) || /\[extensions\]/i.test(body))
      findings.push(
        finding("path_traversal_probe", "critical", "Path traversal hint", url, {
          remediation: "Validate path, dùng allowlist.",
        })
      );
  }
  if (findings.length === 0)
    findings.push(finding("path_traversal_probe", "info", "Traversal probe OK", "Không đọc được /etc/passwd."));
  return result("path_traversal_probe", start, findings);
}

export async function scanDnsSecurity(domain: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  try {
    const dns = await import("dns/promises");
    const a = await dns.resolve4(domain).catch(() => [] as string[]);
    const mx = await dns.resolveMx(domain).catch(() => []);
    if (a.length === 0)
      findings.push(finding("dns_security", "high", "Không có A record", domain));
    else findings.push(finding("dns_security", "info", "DNS A OK", a.join(", ")));
    if (mx.length > 0)
      findings.push(finding("dns_security", "info", "MX records", `${mx.length} record(s).`));
    findings.push(
      finding("dns_security", "info", "DNSSEC/AXFR", "Kiểm tra DNSSEC & zone transfer cần tool chuyên dụng (dig, nmap).", {
        remediation: "OWASP: disable zone transfer, enable DNSSEC.",
      })
    );
  } catch (e) {
    findings.push(
      finding("dns_security", "high", "DNS failed", e instanceof Error ? e.message : "Unknown")
    );
  }
  return result("dns_security", start, findings);
}

export async function scanSubdomainEnum(domain: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const subs = ["www", "admin", "api", "staging", "dev", "test", "mail", "old", "beta"];
  const dns = await import("dns/promises");
  const found: string[] = [];
  for (const sub of subs) {
    const host = `${sub}.${domain}`;
    try {
      await dns.resolve4(host);
      found.push(host);
    } catch {
      /* not found */
    }
  }
  if (found.length > 0) {
    for (const h of found) {
      const sev = /admin|staging|dev|test|old/.test(h) ? "medium" : "info";
      findings.push(
        finding("subdomain_enum", sev, `Subdomain tồn tại: ${h}`, "Resolve được — rà soát bảo mật môi trường.", {
          remediation: "Bảo vệ staging/dev, không public nhạy cảm.",
        })
      );
    }
  } else
    findings.push(finding("subdomain_enum", "info", "Subdomain probe", "Không resolve subdomain phổ biến trong list."));
  return result("subdomain_enum", start, findings);
}

function probePort(host: string, port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const s = createConnection({ host, port, timeout: 2000 }, () => {
      s.destroy();
      resolve(true);
    });
    s.on("error", () => resolve(false));
    s.on("timeout", () => {
      s.destroy();
      resolve(false);
    });
  });
}

export async function scanOpenPortsLight(domain: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const ports: { port: number; svc: string; severity: "high" | "medium" | "info" }[] = [
    { port: 22, svc: "SSH", severity: "info" },
    { port: 80, svc: "HTTP", severity: "info" },
    { port: 443, svc: "HTTPS", severity: "info" },
    { port: 3306, svc: "MySQL", severity: "high" },
    { port: 6379, svc: "Redis", severity: "high" },
    { port: 9200, svc: "Elasticsearch", severity: "high" },
    { port: 27017, svc: "MongoDB", severity: "high" },
  ];
  const open: string[] = [];
  for (const p of ports) {
    if (await probePort(domain, p.port)) {
      open.push(`${p.port}/${p.svc}`);
      if (p.severity !== "info")
        findings.push(
          finding("open_ports_light", p.severity, `Port ${p.port} mở (${p.svc})`, "Database/service port public.", {
            remediation: "Firewall, chỉ allow VPN/internal.",
          })
        );
    }
  }
  if (open.length > 0 && findings.length === 0)
    findings.push(finding("open_ports_light", "info", "Ports mở", open.join(", ")));
  if (open.length === 0)
    findings.push(finding("open_ports_light", "info", "Port scan", "Không kết nối được port trong list (hoặc firewall)."));
  return result("open_ports_light", start, findings);
}
