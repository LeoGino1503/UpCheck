import type { Finding, ScanModuleResult, ScanType } from "./types.js";

export const FETCH_TIMEOUT = 8_000;

export async function safeFetch(
  url: string,
  init?: RequestInit
): Promise<Response | null> {
  try {
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), FETCH_TIMEOUT);
    const res = await fetch(url, {
      ...init,
      signal: controller.signal,
      redirect: "follow",
      headers: {
        "User-Agent": "UpCheck-SecuritySim/0.3",
        ...(init?.headers as Record<string, string>),
      },
    });
    clearTimeout(t);
    return res;
  } catch {
    return null;
  }
}

export function result(
  type: ScanType,
  start: number,
  findings: Finding[],
  passed?: boolean
): ScanModuleResult {
  const p =
    passed ??
    !findings.some((f) => f.severity === "critical" || f.severity === "high");
  return { type, passed: p, findings, durationMs: Date.now() - start };
}

export function finding(
  type: ScanType,
  severity: Finding["severity"],
  title: string,
  detail: string,
  extra?: Partial<Finding>
): Finding {
  return { type, severity, title, detail, ...extra };
}

export async function fetchHome(baseUrl: string): Promise<Response | null> {
  return safeFetch(baseUrl);
}

export function parseCookies(setCookieHeaders: string[]): {
  name: string;
  flags: { httpOnly?: boolean; secure?: boolean; sameSite?: string };
}[] {
  return setCookieHeaders.map((raw) => {
    const parts = raw.split(";").map((p) => p.trim());
    const [nameVal] = parts[0].split("=");
    const name = nameVal?.trim() ?? "unknown";
    const lower = raw.toLowerCase();
    return {
      name,
      flags: {
        httpOnly: lower.includes("httponly"),
        secure: lower.includes("secure"),
        sameSite: lower.match(/samesite=(\w+)/i)?.[1],
      },
    };
  });
}
