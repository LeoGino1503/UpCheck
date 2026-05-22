import { eq, desc, asc, and, gte } from "drizzle-orm";
import { db } from "../db/index.js";
import { monitors, checks } from "../db/schema.js";
import type { PingMetrics } from "./ping.js";

export type EndpointMetric = {
  monitorId: string;
  name: string;
  url: string;
  path: string;
  status: string;
  lastCheck: string | null;
  current: {
    responseMs: number | null;
    statusCode: number | null;
    contentType: string | null;
    contentLength: number | null;
    ttfbMs: number | null;
    error: string | null;
  };
  stats24h: {
    checks: number;
    uptimePercent: number;
    avgMs: number | null;
    minMs: number | null;
    maxMs: number | null;
    p95Ms: number | null;
  };
};

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.ceil((p / 100) * sorted.length) - 1;
  return sorted[Math.max(0, idx)];
}

export async function getSiteEndpointMetrics(
  siteId: string,
  historyHours = 24
): Promise<EndpointMetric[]> {
  const siteMonitors = await db
    .select()
    .from(monitors)
    .where(eq(monitors.siteId, siteId));

  const since = new Date(Date.now() - historyHours * 3600000);
  const result: EndpointMetric[] = [];

  for (const m of siteMonitors) {
    const history = await db
      .select()
      .from(checks)
      .where(and(eq(checks.monitorId, m.id), gte(checks.checkedAt, since)))
      .orderBy(desc(checks.checkedAt))
      .limit(200);

    const latencies = history
      .map((c) => c.responseMs)
      .filter((x): x is number => x != null)
      .sort((a, b) => a - b);

    const upCount = history.filter((c) => c.status === "up").length;
    const checksCount = history.length;

    let path = "/";
    try {
      path = new URL(m.url).pathname || "/";
    } catch {
      /* ignore */
    }

    const lastRow = history[0];
    const lastMetrics = lastRow?.metrics
      ? (lastRow.metrics as PingMetrics)
      : null;

    result.push({
      monitorId: m.id,
      name: m.name,
      url: m.url,
      path,
      status: m.lastStatus ?? "unknown",
      lastCheck: m.lastCheckedAt?.toISOString() ?? null,
      current: {
        responseMs: m.lastResponseMs,
        statusCode: m.lastStatusCode,
        contentType: lastMetrics?.contentType ?? null,
        contentLength: lastMetrics?.contentLength ?? null,
        ttfbMs: lastMetrics?.ttfbMs ?? m.lastResponseMs,
        error: m.lastError,
      },
      stats24h: {
        checks: checksCount,
        uptimePercent: checksCount ? Math.round((upCount / checksCount) * 1000) / 10 : 0,
        avgMs: latencies.length
          ? Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length)
          : null,
        minMs: latencies.length ? latencies[0] : null,
        maxMs: latencies.length ? latencies[latencies.length - 1] : null,
        p95Ms: latencies.length ? percentile(latencies, 95) : null,
      },
    });
  }

  return result;
}

export async function getMonitorHistory(monitorId: string, limit = 50) {
  return db
    .select()
    .from(checks)
    .where(eq(checks.monitorId, monitorId))
    .orderBy(desc(checks.checkedAt))
    .limit(limit);
}

export type LatencyPoint = {
  at: string;
  responseMs: number | null;
  status: "up" | "down";
};

export type MonitorLatencySeries = {
  monitorId: string;
  name: string;
  url: string;
  points: LatencyPoint[];
};

export async function getSiteLatencyChart(
  siteId: string,
  hours = 24
): Promise<{ hours: number; series: MonitorLatencySeries[] }> {
  const siteMonitors = await db
    .select()
    .from(monitors)
    .where(eq(monitors.siteId, siteId));

  const since = new Date(Date.now() - hours * 3600000);
  const series: MonitorLatencySeries[] = [];

  for (const m of siteMonitors) {
    const rows = await db
      .select()
      .from(checks)
      .where(and(eq(checks.monitorId, m.id), gte(checks.checkedAt, since)))
      .orderBy(asc(checks.checkedAt))
      .limit(500);

    series.push({
      monitorId: m.id,
      name: m.name,
      url: m.url,
      points: rows.map((r) => ({
        at: r.checkedAt.toISOString(),
        responseMs: r.responseMs,
        status: r.status as "up" | "down",
      })),
    });
  }

  return { hours, series };
}
