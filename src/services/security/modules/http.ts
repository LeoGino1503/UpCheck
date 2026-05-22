import { finding, fetchHome, parseCookies, result, safeFetch } from "../helpers.js";
import type { ScanModuleResult } from "../types.js";

const SECURITY_HEADERS: {
  header: string;
  severity: "medium" | "low" | "info";
  title: string;
}[] = [
  { header: "strict-transport-security", severity: "medium", title: "Thiếu HSTS" },
  { header: "content-security-policy", severity: "medium", title: "Thiếu CSP" },
  { header: "x-frame-options", severity: "low", title: "Thiếu X-Frame-Options" },
  { header: "x-content-type-options", severity: "low", title: "Thiếu X-Content-Type-Options" },
  { header: "referrer-policy", severity: "low", title: "Thiếu Referrer-Policy" },
  { header: "permissions-policy", severity: "info", title: "Thiếu Permissions-Policy" },
  { header: "cross-origin-opener-policy", severity: "info", title: "Thiếu COOP" },
  { header: "cross-origin-resource-policy", severity: "info", title: "Thiếu CORP" },
  { header: "cross-origin-embedder-policy", severity: "info", title: "Thiếu COEP" },
];

export async function scanSecurityHeaders(baseUrl: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const res = await fetchHome(baseUrl);
  if (!res) {
    return result("security_headers", start, [
      finding("security_headers", "high", "Không kết nối", "Không fetch được trang chủ."),
    ]);
  }
  for (const c of SECURITY_HEADERS) {
    if (!res.headers.get(c.header)) {
      findings.push(
        finding("security_headers", c.severity, c.title, `Header ${c.header} không có.`, {
          evidence: { missing: c.header },
          remediation: `Thêm header ${c.header} trên reverse proxy hoặc app.`,
        })
      );
    }
  }
  const server = res.headers.get("server");
  const powered = res.headers.get("x-powered-by");
  if (server)
    findings.push(
      finding("security_headers", "info", "Server header lộ", `Server: ${server}`, {
        evidence: { server },
      })
    );
  if (powered)
    findings.push(
      finding("security_headers", "low", "X-Powered-By lộ", powered, { evidence: { powered } })
    );
  return result("security_headers", start, findings);
}

export async function scanHstsStrength(baseUrl: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const res = await fetchHome(baseUrl);
  if (!res) return result("hsts_strength", start, []);
  const hsts = res.headers.get("strict-transport-security");
  if (!hsts) {
    findings.push(
      finding("hsts_strength", "high", "Không có HSTS", "Site không gửi Strict-Transport-Security.")
    );
    return result("hsts_strength", start, findings, false);
  }
  const maxAgeMatch = hsts.match(/max-age=(\d+)/i);
  const maxAge = maxAgeMatch ? parseInt(maxAgeMatch[1], 10) : 0;
  if (maxAge < 31536000)
    findings.push(
      finding("hsts_strength", "medium", "max-age thấp", `max-age=${maxAge} (khuyến nghị ≥ 1 năm).`, {
        evidence: { hsts },
      })
    );
  if (!/includesubdomains/i.test(hsts))
    findings.push(
      finding("hsts_strength", "low", "Thiếu includeSubDomains", "HSTS không bao phủ subdomain.", {
        evidence: { hsts },
      })
    );
  if (!/preload/i.test(hsts))
    findings.push(
      finding("hsts_strength", "info", "Chưa preload", "Có thể đăng ký HSTS preload list.", {
        evidence: { hsts },
      })
    );
  if (findings.length === 0)
    findings.push(finding("hsts_strength", "info", "HSTS mạnh", `Cấu hình: ${hsts}`));
  return result("hsts_strength", start, findings);
}

export async function scanCookieSecurity(baseUrl: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const res = await fetchHome(baseUrl);
  if (!res) return result("cookie_security", start, []);
  const raw = res.headers.getSetCookie?.() ?? [];
  const legacy = res.headers.get("set-cookie");
  const cookies = raw.length ? raw : legacy ? [legacy] : [];
  if (cookies.length === 0) {
    findings.push(
      finding("cookie_security", "info", "Không thấy Set-Cookie", "Response không đặt cookie trên homepage.")
    );
    return result("cookie_security", start, findings);
  }
  for (const c of parseCookies(cookies)) {
    if (!c.flags.httpOnly)
      findings.push(
        finding("cookie_security", "high", `Cookie ${c.name} thiếu HttpOnly`, "Có thể bị đánh cắp qua XSS.", {
          remediation: "Thêm flag HttpOnly cho session cookie.",
        })
      );
    if (!c.flags.secure && baseUrl.startsWith("https"))
      findings.push(
        finding("cookie_security", "medium", `Cookie ${c.name} thiếu Secure`, "Cookie có thể gửi qua HTTP.", {
          remediation: "Thêm flag Secure.",
        })
      );
    if (!c.flags.sameSite)
      findings.push(
        finding("cookie_security", "medium", `Cookie ${c.name} thiếu SameSite`, "Tăng rủi ro CSRF.", {
          remediation: "Đặt SameSite=Lax hoặc Strict.",
        })
      );
    else if (c.flags.sameSite?.toLowerCase() === "none" && !c.flags.secure)
      findings.push(
        finding("cookie_security", "high", `SameSite=None cần Secure`, `Cookie ${c.name}`, {})
      );
  }
  return result("cookie_security", start, findings);
}

export async function scanCors(baseUrl: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const evilOrigin = "https://evil-upcheck-probe.example";
  const res = await safeFetch(baseUrl, {
    headers: { Origin: evilOrigin, "Access-Control-Request-Method": "GET" },
  });
  if (!res) return result("cors", start, []);
  const acao = res.headers.get("access-control-allow-origin");
  const acac = res.headers.get("access-control-allow-credentials");
  if (acao === "*")
    findings.push(
      finding("cors", "high", "CORS wildcard *", "Access-Control-Allow-Origin: *", {
        remediation: "Giới hạn origin cụ thể thay vì *.",
      })
    );
  if (acao === "*" && acac === "true")
    findings.push(
      finding("cors", "critical", "CORS * + credentials", "Cấu hình CORS nguy hiểm.", {})
    );
  if (acao === evilOrigin)
    findings.push(
      finding("cors", "critical", "CORS origin reflection", `Phản chiếu Origin: ${evilOrigin}`, {
        remediation: "Không echo Origin từ request.",
      })
    );
  if (!acao)
    findings.push(finding("cors", "info", "CORS không mở rộng", "Không thấy ACAO trên probe."));
  return result("cors", start, findings);
}

export async function scanHttpMethods(baseUrl: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  for (const method of ["TRACE", "PUT", "DELETE"] as const) {
    const res = await safeFetch(baseUrl, { method });
    if (!res) continue;
    if (method === "TRACE" && res.status !== 405 && res.status !== 501)
      findings.push(
        finding("http_methods", "high", "TRACE enabled", `HTTP ${res.status} cho TRACE.`, {
          remediation: "Tắt TRACE trên web server.",
        })
      );
    if ((method === "PUT" || method === "DELETE") && res.status < 400 && res.status !== 405)
      findings.push(
        finding("http_methods", "medium", `${method} có thể bật`, `Trả ${res.status} — kiểm tra có cần public không.`, {
          evidence: { method, status: res.status },
        })
      );
  }
  if (findings.length === 0)
    findings.push(finding("http_methods", "info", "Methods OK", "TRACE/PUT/DELETE không bật rõ ràng."));
  return result("http_methods", start, findings);
}

export async function scanInfoDisclosure(baseUrl: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const res = await fetchHome(baseUrl);
  if (!res) return result("info_disclosure", start, []);
  const body = await res.text().catch(() => "");
  const patterns: { re: RegExp; title: string; severity: "high" | "medium" | "low" }[] = [
    { re: /at\s+\w+\.\w+\s*\(/i, title: "Stack trace leak", severity: "high" },
    { re: /debug\s*[=:]\s*true/i, title: "Debug mode hint", severity: "medium" },
    { re: /laravel|django|express|next\.js|wordpress/i, title: "Framework fingerprint", severity: "low" },
    { re: /php\/[\d.]+/i, title: "PHP version leak", severity: "medium" },
  ];
  for (const p of patterns) {
    if (p.re.test(body))
      findings.push(
        finding("info_disclosure", p.severity, p.title, "Phát hiện trong HTML response.", {
          remediation: "Tắt debug, ẩn stack trace trong production.",
        })
      );
  }
  return result("info_disclosure", start, findings);
}

export async function scanWafDetection(baseUrl: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const res = await fetchHome(baseUrl);
  if (!res) return result("waf_detection", start, []);
  const server = (res.headers.get("server") ?? "").toLowerCase();
  const cf = res.headers.get("cf-ray");
  const wafHeaders = [
    ["cf-ray", "Cloudflare"],
    ["x-akamai", "Akamai"],
    ["x-cdn", "CDN/WAF"],
    ["x-sucuri", "Sucuri"],
  ] as const;
  let detected = false;
  for (const [h, name] of wafHeaders) {
    if (res.headers.get(h)) {
      findings.push(finding("waf_detection", "info", `WAF/CDN: ${name}`, `Header ${h} present.`));
      detected = true;
    }
  }
  if (cf) findings.push(finding("waf_detection", "info", "Cloudflare", "cf-ray detected."));
  if (/cloudflare/i.test(server))
    findings.push(finding("waf_detection", "info", "Cloudflare (server)", server));
  if (!detected)
    findings.push(
      finding("waf_detection", "low", "Không phát hiện WAF", "Không thấy header WAF phổ biến — cân nhắc bảo vệ edge.", {
        remediation: "Cloudflare, AWS WAF, hoặc ModSecurity.",
      })
    );
  return result("waf_detection", start, findings);
}
