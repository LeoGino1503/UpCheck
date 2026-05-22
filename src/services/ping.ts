export type PingMetrics = {
  path: string;
  method: string;
  statusCode: number | null;
  responseMs: number | null;
  ttfbMs: number | null;
  contentType: string | null;
  contentLength: number | null;
  finalUrl: string | null;
  redirectCount: number;
  isHttps: boolean;
  ok: boolean;
};

export type PingResult = {
  status: "up" | "down";
  responseMs: number | null;
  statusCode: number | null;
  error: string | null;
  metrics: PingMetrics;
};

const TIMEOUT_MS = 12_000;

function emptyMetrics(url: string): PingMetrics {
  let path = "/";
  try {
    path = new URL(url).pathname || "/";
  } catch {
    /* ignore */
  }
  return {
    path,
    method: "GET",
    statusCode: null,
    responseMs: null,
    ttfbMs: null,
    contentType: null,
    contentLength: null,
    finalUrl: null,
    redirectCount: 0,
    isHttps: url.startsWith("https"),
    ok: false,
  };
}

export async function pingUrl(url: string): Promise<PingResult> {
  const start = Date.now();
  const metrics = emptyMetrics(url);
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), TIMEOUT_MS);

  try {
    const parsed = new URL(url);
    if (!["http:", "https:"].includes(parsed.protocol)) {
      return {
        status: "down",
        responseMs: null,
        statusCode: null,
        error: "Chỉ hỗ trợ HTTP/HTTPS",
        metrics: { ...metrics, path: parsed.pathname },
      };
    }

    metrics.path = parsed.pathname || "/";
    metrics.isHttps = parsed.protocol === "https:";
    metrics.method = "GET";

    const res = await fetch(url, {
      method: "GET",
      signal: controller.signal,
      redirect: "follow",
      headers: { "User-Agent": "UpCheck/0.3 (+uptime-monitor)" },
    });

    const responseMs = Date.now() - start;
    const up = res.status >= 200 && res.status < 400;

    metrics.statusCode = res.status;
    metrics.responseMs = responseMs;
    metrics.ttfbMs = responseMs;
    metrics.contentType = res.headers.get("content-type");
    const cl = res.headers.get("content-length");
    metrics.contentLength = cl ? parseInt(cl, 10) : null;
    metrics.finalUrl = res.url;
    metrics.ok = up;
    if (res.url !== url) metrics.redirectCount = 1;

    return {
      status: up ? "up" : "down",
      responseMs,
      statusCode: res.status,
      error: up ? null : `HTTP ${res.status}`,
      metrics,
    };
  } catch (err) {
    const responseMs = Date.now() - start;
    return {
      status: "down",
      responseMs,
      statusCode: null,
      error: err instanceof Error ? err.message : "Unknown error",
      metrics: { ...metrics, responseMs, ttfbMs: responseMs },
    };
  } finally {
    clearTimeout(timeout);
  }
}

export function shouldCheckMonitor(
  lastCheckedAt: Date | null,
  intervalMinutes: number
): boolean {
  if (!lastCheckedAt) return true;
  return Date.now() - lastCheckedAt.getTime() >= intervalMinutes * 60_000;
}
