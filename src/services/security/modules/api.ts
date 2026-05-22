import { finding, result, safeFetch } from "../helpers.js";
import type { ScanModuleResult } from "../types.js";

const API_PATHS = [
  "/swagger",
  "/swagger-ui",
  "/swagger-ui.html",
  "/api-docs",
  "/openapi.json",
  "/graphql",
  "/api",
  "/v1/api",
  "/.well-known/openapi",
];

export async function scanApiDiscovery(baseUrl: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const base = baseUrl.replace(/\/$/, "");
  for (const path of API_PATHS) {
    const url = `${base}${path}`;
    const res = await safeFetch(url);
    if (!res || res.status === 404) continue;
    if (res.status < 400) {
      const body = await res.text().catch(() => "");
      const isSwagger = /swagger|openapi|"paths":/i.test(body);
      const isGraphql = /graphql|__schema/i.test(body);
      findings.push(
        finding(
          "api_discovery",
          isSwagger || isGraphql ? "high" : "medium",
          `API exposed: ${path}`,
          `HTTP ${res.status}`,
          {
            evidence: { url, isSwagger, isGraphql },
            remediation: "Auth cho API docs, tắt introspection production.",
          }
        )
      );
    }
  }
  if (findings.length === 0)
    findings.push(finding("api_discovery", "info", "API discovery", "Không thấy Swagger/GraphQL public."));
  return result("api_discovery", start, findings);
}

export async function scanRateLimit(baseUrl: string): Promise<ScanModuleResult> {
  const start = Date.now();
  const findings = [];
  const burst = Number(process.env.SCAN_RATE_BURST ?? 15);
  const results: { status: number; ms: number }[] = [];
  const tasks = Array.from({ length: burst }, async () => {
    const t0 = Date.now();
    const res = await safeFetch(baseUrl);
    return { status: res?.status ?? 0, ms: Date.now() - t0 };
  });
  results.push(...(await Promise.all(tasks)));
  const count429 = results.filter((r) => r.status === 429).length;
  const count503 = results.filter((r) => r.status === 503).length;
  if (count429 === 0 && count503 === 0)
    findings.push(
      finding("rate_limit", "medium", "Không thấy rate limiting", `${burst} requests không 429/503.`, {
        remediation: "Per-IP / per-token rate limit, burst protection.",
      })
    );
  else
    findings.push(
      finding("rate_limit", "info", "Rate limiting detected", `429: ${count429}, 503: ${count503}.`)
    );
  return result("rate_limit", start, findings, count429 > 0 || count503 > 0);
}
