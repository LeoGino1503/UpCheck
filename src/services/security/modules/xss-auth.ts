import { finding, fetchHome, result, safeFetch } from "../helpers.js";
import type { ScanModuleResult } from "../types.js";

export async function scanXssReflected(baseUrl: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const payload = "<upcheck-xss-probe>";
  const url = `${baseUrl}${baseUrl.includes("?") ? "&" : "?"}q=${encodeURIComponent(payload)}`;
  const res = await safeFetch(url);
  if (!res) {
    return result("xss_reflected", start, [
      finding("xss_reflected", "medium", "Không test được", "Fetch failed."),
    ]);
  }
  const body = await res.text().catch(() => "");
  if (body.includes(payload))
    findings.push(
      finding("xss_reflected", "high", "Reflected XSS", "Payload không encode trong HTML.", {
        remediation: "Escape output, CSP script-src.",
      })
    );
  else findings.push(finding("xss_reflected", "info", "Reflected probe OK", "Payload không reflect."));
  return result("xss_reflected", start, findings);
}

export async function scanXssDomHints(baseUrl: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const res = await fetchHome(baseUrl);
  if (!res) return result("xss_dom_hints", start, []);
  const body = await res.text().catch(() => "");
  const sinks = [
    { re: /\.innerHTML\s*=/i, name: "innerHTML" },
    { re: /document\.write\s*\(/i, name: "document.write" },
    { re: /\beval\s*\(/i, name: "eval" },
    { re: /location\.hash/i, name: "location.hash usage" },
  ];
  for (const s of sinks) {
    if (s.re.test(body))
      findings.push(
        finding("xss_dom_hints", "medium", `DOM sink: ${s.name}`, "Phát hiện trong JS client — rà soát nguồn user input.", {
          remediation: "Tránh gán user data vào sink không sanitize.",
        })
      );
  }
  if (findings.length === 0)
    findings.push(finding("xss_dom_hints", "info", "DOM hints", "Không thấy sink phổ biến trong HTML."));
  return result("xss_dom_hints", start, findings);
}

export async function scanCsrf(baseUrl: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const res = await fetchHome(baseUrl);
  if (!res) return result("csrf", start, []);
  const body = await res.text().catch(() => "");
  const hasForm = /<form/i.test(body);
  const hasCsrfToken = /csrf|_token|authenticity_token|__RequestVerificationToken/i.test(body);
  if (hasForm && !hasCsrfToken)
    findings.push(
      finding("csrf", "medium", "Form không thấy CSRF token", "HTML có form — kiểm tra POST endpoints.", {
        remediation: "CSRF token, SameSite cookies, double-submit.",
      })
    );
  const cookies = res.headers.get("set-cookie") ?? "";
  if (hasForm && !/samesite/i.test(cookies))
    findings.push(
      finding("csrf", "low", "Cookie thiếu SameSite", "Bổ sung SameSite cho session cookie.")
    );
  if (findings.length === 0)
    findings.push(finding("csrf", "info", "CSRF hints OK", "Có token hoặc không có form trên homepage."));
  return result("csrf", start, findings);
}
