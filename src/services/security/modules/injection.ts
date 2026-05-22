import { finding, result, safeFetch } from "../helpers.js";
import type { ScanModuleResult } from "../types.js";

const SQL_ERRORS = [
  /sql syntax/i,
  /mysql/i,
  /postgresql/i,
  /sqlite/i,
  /ora-\d+/i,
  /unclosed quotation/i,
  /SQLSTATE/i,
];

export async function scanSqliProbe(baseUrl: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const probes = [
    { url: `${baseUrl}?id=1'`, label: "quote" },
    { url: `${baseUrl}?id=1' OR '1'='1`, label: "boolean" },
    { url: `${baseUrl}?id=1 AND 1=2`, label: "boolean-and" },
  ];
  for (const p of probes) {
    const res = await safeFetch(p.url);
    if (!res) continue;
    const body = await res.text().catch(() => "");
    for (const pat of SQL_ERRORS) {
      if (pat.test(body)) {
        findings.push(
          finding("sqli_probe", "critical", "SQL error leak", `Probe ${p.label}: lộ lỗi SQL.`, {
            evidence: { url: p.url, pattern: pat.source },
            remediation: "Parameterized queries, ẩn lỗi DB.",
          })
        );
        break;
      }
    }
    if (res.status === 500)
      findings.push(
        finding("sqli_probe", "medium", "HTTP 500 on SQL probe", p.url, { evidence: { label: p.label } })
      );
  }
  if (findings.length === 0)
    findings.push(
      finding("sqli_probe", "info", "Không thấy SQL leak", "Probe cơ bản — không thay thế sqlmap.")
    );
  return result("sqli_probe", start, findings);
}

export async function scanNosqlProbe(baseUrl: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const probes = [
    `${baseUrl}?user[$ne]=1`,
    `${baseUrl}?id[$gt]=`,
    `${baseUrl}?q={"$where":"1"}`,
  ];
  const nosqlPatterns = [/mongodb/i, /bson/i, /unrecognized.*operator/i];
  for (const url of probes) {
    const res = await safeFetch(url);
    if (!res) continue;
    const body = await res.text().catch(() => "");
    for (const pat of nosqlPatterns) {
      if (pat.test(body))
        findings.push(
          finding("nosql_probe", "high", "NoSQL error hint", url, { evidence: { pattern: pat.source } })
        );
    }
  }
  if (findings.length === 0)
    findings.push(finding("nosql_probe", "info", "NoSQL probe OK", "Không thấy lỗi NoSQL rõ."));
  return result("nosql_probe", start, findings);
}

export async function scanSstiProbe(baseUrl: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const payloads = [
    { q: "{{7*7}}", expect: "49" },
    { q: "${7*7}", expect: "49" },
    { q: "#{7*7}", expect: "49" },
  ];
  for (const p of payloads) {
    const url = `${baseUrl}${baseUrl.includes("?") ? "&" : "?"}name=${encodeURIComponent(p.q)}`;
    const res = await safeFetch(url);
    if (!res) continue;
    const body = await res.text().catch(() => "");
    if (body.includes(p.expect))
      findings.push(
        finding("ssti_probe", "critical", "SSTI có thể thành công", `Payload ${p.q} → ${p.expect} trong response.`, {
          remediation: "Không render template với user input.",
        })
      );
  }
  if (findings.length === 0)
    findings.push(finding("ssti_probe", "info", "SSTI probe", "Không phát hiện evaluation."));
  return result("ssti_probe", start, findings);
}

export async function scanCmdInjectionProbe(baseUrl: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const probes = [`${baseUrl}?cmd=;id`, `${baseUrl}?file=|id`, `${baseUrl}?exec=&&whoami`];
  const cmdPatterns = [/uid=\d+/i, /root:x:/i, /www-data/i, /bin\/bash/i];
  for (const url of probes) {
    const res = await safeFetch(url);
    if (!res) continue;
    const body = await res.text().catch(() => "");
    for (const pat of cmdPatterns) {
      if (pat.test(body))
        findings.push(
          finding("cmd_injection_probe", "critical", "Command output leak", url, {
            remediation: "Không gọi shell với user input.",
          })
        );
    }
  }
  if (findings.length === 0)
    findings.push(
      finding("cmd_injection_probe", "info", "CMD probe OK", "Không thấy output shell — probe nhẹ.")
    );
  return result("cmd_injection_probe", start, findings);
}
