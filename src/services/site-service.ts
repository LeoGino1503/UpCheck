import { eq, and, desc } from "drizzle-orm";
import { nanoid } from "nanoid";
import { db } from "../db/index.js";
import { sites, monitors, checks, securityScans, scanFindings } from "../db/schema.js";
import type { Site, Monitor } from "../db/schema.js";
import { parseSiteTarget, normalizeUrl } from "../lib/domain.js";
import { pingUrl, shouldCheckMonitor } from "./ping.js";
import { runSecurityScan } from "./security/runner.js";
import type { ScanTypeId } from "../lib/scan-catalog.js";
import type { ScanModuleResult } from "./security/types.js";
import { cacheGet, cacheSet, cacheDel, cacheKeys, CACHE_TTL } from "../redis/index.js";
import { getPlanLimits } from "../lib/plans.js";
import { users } from "../db/schema.js";

export async function createSite(
  userId: string,
  input: { domain: string; name?: string }
): Promise<Site | { error: string }> {
  const [user] = await db.select().from(users).where(eq(users.id, userId)).limit(1);
  const limits = getPlanLimits(user?.plan ?? "free");
  const userSites = await getUserSites(userId);
  if (limits.maxSites >= 0 && userSites.length >= limits.maxSites) {
    return { error: `Gói ${limits.name}: tối đa ${limits.maxSites} sites` };
  }

  const parsed = parseSiteTarget(input.domain);
  const [site] = await db
    .insert(sites)
    .values({
      id: nanoid(),
      userId,
      domain: parsed.domain,
      name: input.name?.trim() || parsed.domain,
      baseUrl: parsed.baseUrl,
    })
    .returning();

  await db.insert(monitors).values({
    id: nanoid(),
    siteId: site.id,
    name: "Homepage",
    url: parsed.baseUrl,
    intervalMinutes: 15,
    isActive: true,
  });

  return site;
}

export async function getUserSites(userId: string): Promise<Site[]> {
  return db.select().from(sites).where(eq(sites.userId, userId)).orderBy(desc(sites.createdAt));
}

export async function getSiteForUser(
  siteId: string,
  userId: string
): Promise<Site | null> {
  const [site] = await db
    .select()
    .from(sites)
    .where(and(eq(sites.id, siteId), eq(sites.userId, userId)))
    .limit(1);
  return site ?? null;
}

export async function deleteSite(siteId: string, userId: string): Promise<boolean> {
  const site = await getSiteForUser(siteId, userId);
  if (!site) return false;
  await db.delete(sites).where(eq(sites.id, siteId));
  await cacheDel(cacheKeys.sitePing(siteId));
  await cacheDel(cacheKeys.siteDashboard(siteId));
  return true;
}

export async function addMonitor(
  siteId: string,
  userId: string,
  input: { name: string; url: string; intervalMinutes?: number }
): Promise<Monitor | null | { error: string }> {
  const site = await getSiteForUser(siteId, userId);
  if (!site) return null;

  const [user] = await db.select().from(users).where(eq(users.id, userId)).limit(1);
  const limits = getPlanLimits(user?.plan ?? "free");
  const existing = await getSiteMonitors(siteId);
  if (existing.length >= limits.maxMonitorsPerSite) {
    return { error: `Gói ${limits.name}: tối đa ${limits.maxMonitorsPerSite} endpoints` };
  }

  let interval = input.intervalMinutes ?? limits.minIntervalMinutes;
  if (interval < limits.minIntervalMinutes) interval = limits.minIntervalMinutes;

  const url = normalizeUrl(input.url, site.baseUrl);
  const [monitor] = await db
    .insert(monitors)
    .values({
      id: nanoid(),
      siteId,
      name: input.name,
      url,
      intervalMinutes: interval,
      isActive: true,
    })
    .returning();
  return monitor;
}

export async function getSiteMonitors(siteId: string): Promise<Monitor[]> {
  return db.select().from(monitors).where(eq(monitors.siteId, siteId));
}

export async function pingMonitor(monitorId: string) {
  const [monitor] = await db
    .select()
    .from(monitors)
    .where(eq(monitors.id, monitorId))
    .limit(1);
  if (!monitor || !monitor.isActive) return null;

  const result = await pingUrl(monitor.url);
  const now = new Date();

  await db.insert(checks).values({
    id: nanoid(),
    monitorId,
    status: result.status,
    responseMs: result.responseMs,
    statusCode: result.statusCode,
    error: result.error,
    metrics: result.metrics as Record<string, unknown>,
    checkedAt: now,
  });

  await db
    .update(monitors)
    .set({
      lastCheckedAt: now,
      lastStatus: result.status,
      lastResponseMs: result.responseMs,
      lastStatusCode: result.statusCode,
      lastError: result.error,
    })
    .where(eq(monitors.id, monitorId));

  return { monitor, result, checkedAt: now };
}

export async function pingSite(siteId: string) {
  const siteMonitors = await getSiteMonitors(siteId);
  const results = [];
  for (const m of siteMonitors.filter((x) => x.isActive)) {
    const r = await pingMonitor(m.id);
    if (r) results.push(r);
  }

  const summary = {
    siteId,
    checkedAt: new Date().toISOString(),
    monitors: results.map((r) => ({
      id: r.monitor.id,
      name: r.monitor.name,
      url: r.monitor.url,
      path: r.result.metrics.path,
      status: r.result.status,
      responseMs: r.result.responseMs,
      statusCode: r.result.statusCode,
      ttfbMs: r.result.metrics.ttfbMs,
      contentType: r.result.metrics.contentType,
      contentLength: r.result.metrics.contentLength,
      finalUrl: r.result.metrics.finalUrl,
      error: r.result.error,
      metrics: r.result.metrics,
    })),
    overall:
      results.length === 0
        ? "unknown"
        : results.every((r) => r.result.status === "up")
          ? "up"
          : results.some((r) => r.result.status === "up")
            ? "degraded"
            : "down",
  };

  await cacheSet(cacheKeys.sitePing(siteId), summary, CACHE_TTL.ping);
  await cacheDel(cacheKeys.siteDashboard(siteId));
  return summary;
}

export async function getSiteStatus(siteId: string, force = false) {
  if (!force) {
    const cached = await cacheGet<ReturnType<typeof pingSite>>(cacheKeys.sitePing(siteId));
    if (cached) return { ...cached, cached: true };
  }
  const live = await pingSite(siteId);
  return { ...live, cached: false };
}

export type DashboardPayload = {
  siteId: string;
  domain: string;
  baseUrl: string;
  generatedAt: string;
  uptime: {
    overall: string;
    monitors: {
      name: string;
      url: string;
      path?: string;
      status: string;
      responseMs: number | null;
      statusCode?: number | null;
      ttfbMs?: number | null;
      contentType?: string | null;
    }[];
  };
  endpoints?: import("./metrics-service.js").EndpointMetric[];
  security: {
    lastScanAt: string | null;
    riskScore: number | null;
    openFindings: number;
  };
  widgets: {
    id: string;
    title: string;
    value: string | number;
    unit?: string;
  }[];
};

export async function buildDashboard(siteId: string): Promise<DashboardPayload | null> {
  const cached = await cacheGet<DashboardPayload>(cacheKeys.siteDashboard(siteId));
  if (cached) return cached;

  const [site] = await db.select().from(sites).where(eq(sites.id, siteId)).limit(1);
  if (!site) return null;

  const status = await getSiteStatus(siteId, false);
  const siteMonitors = await getSiteMonitors(siteId);

  const [lastScan] = await db
    .select()
    .from(securityScans)
    .where(eq(securityScans.siteId, siteId))
    .orderBy(desc(securityScans.createdAt))
    .limit(1);

  let openFindings = 0;
  if (lastScan?.id) {
    const findings = await db
      .select()
      .from(scanFindings)
      .where(eq(scanFindings.scanId, lastScan.id));
    openFindings = findings.filter(
      (f) =>
        f.severity === "critical" ||
        f.severity === "high" ||
        f.severity === "medium"
    ).length;
  }

  const widgets: DashboardPayload["widgets"] = [
    {
      id: "overall",
      title: "Trạng thái tổng",
      value: status.overall.toUpperCase(),
    },
    {
      id: "monitors",
      title: "Monitors",
      value: siteMonitors.length,
    },
    {
      id: "risk",
      title: "Risk score",
      value: lastScan?.riskScore ?? "—",
      unit: lastScan?.riskScore != null ? "/100" : undefined,
    },
    {
      id: "findings",
      title: "Findings (med+high)",
      value: openFindings,
    },
  ];

  if (status.monitors[0]?.responseMs != null) {
    widgets.push({
      id: "latency",
      title: "Latency (homepage)",
      value: status.monitors[0].responseMs,
      unit: "ms",
    });
  }

  const { getSiteEndpointMetrics } = await import("./metrics-service.js");
  const endpoints = await getSiteEndpointMetrics(siteId);

  const latencyVals = endpoints
    .map((e) => e.current.responseMs)
    .filter((x): x is number => x != null);
  const avgLatency =
    latencyVals.length > 0
      ? Math.round(latencyVals.reduce((a, b) => a + b, 0) / latencyVals.length)
      : null;

  if (avgLatency != null) {
    widgets.push({ id: "avg_latency", title: "Avg latency", value: avgLatency, unit: "ms" });
  }

  const payload: DashboardPayload = {
    siteId,
    domain: site.domain,
    baseUrl: site.baseUrl,
    generatedAt: new Date().toISOString(),
    uptime: {
      overall: status.overall,
      monitors: status.monitors.map((m) => ({
        name: m.name,
        url: m.url,
        path: m.path,
        status: m.status,
        responseMs: m.responseMs,
        statusCode: m.statusCode,
        ttfbMs: m.ttfbMs,
        contentType: m.contentType,
      })),
    },
    endpoints,
    security: {
      lastScanAt: lastScan?.completedAt?.toISOString() ?? null,
      riskScore: lastScan?.riskScore ?? null,
      openFindings,
    },
    widgets,
  };

  await cacheSet(cacheKeys.siteDashboard(siteId), payload, CACHE_TTL.dashboard);
  return payload;
}

export async function startSecurityScan(
  siteId: string,
  types: ScanTypeId[]
): Promise<string | null> {
  const [site] = await db.select().from(sites).where(eq(sites.id, siteId)).limit(1);
  if (!site) return null;

  const scanId = nanoid();
  await db.insert(securityScans).values({
    id: scanId,
    siteId,
    status: "running",
    types,
    startedAt: new Date(),
  });

  const { hostname } = parseSiteTarget(site.baseUrl);
  runScanAsync(scanId, site.baseUrl, hostname, types).catch(console.error);
  return scanId;
}

async function runScanAsync(
  scanId: string,
  baseUrl: string,
  domain: string,
  types: ScanTypeId[]
) {
  try {
    const { modules, riskScore, securityScore, severityCounts } =
      await runSecurityScan(baseUrl, domain, types);

    for (const mod of modules) {
      for (const f of mod.findings) {
        await db.insert(scanFindings).values({
          id: nanoid(),
          scanId,
          type: mod.type,
          severity: f.severity,
          title: f.title,
          detail: f.detail,
          evidence: f.evidence ?? null,
        });
      }
    }

    const results: Record<string, ScanModuleResult> = {};
    for (const m of modules) results[m.type] = m;

    await db
      .update(securityScans)
      .set({
        status: "completed",
        results: { modules: results, severityCounts, securityScore },
        riskScore,
        completedAt: new Date(),
      })
      .where(eq(securityScans.id, scanId));

    const scan = await db
      .select()
      .from(securityScans)
      .where(eq(securityScans.id, scanId))
      .limit(1);
    if (scan[0]) {
      await cacheDel(cacheKeys.siteDashboard(scan[0].siteId));
    }
  } catch (e) {
    await db
      .update(securityScans)
      .set({
        status: "failed",
        results: { error: e instanceof Error ? e.message : "Unknown" },
        completedAt: new Date(),
      })
      .where(eq(securityScans.id, scanId));
  }
}

export async function getScan(scanId: string) {
  const [scan] = await db
    .select()
    .from(securityScans)
    .where(eq(securityScans.id, scanId))
    .limit(1);
  if (!scan) return null;
  const findings = await db
    .select()
    .from(scanFindings)
    .where(eq(scanFindings.scanId, scanId));
  return { scan, findings };
}

/** Cron HTTP — chỉ ping monitor đến hạn theo intervalMinutes */
export async function cronPingAll() {
  const active = await db.select().from(monitors).where(eq(monitors.isActive, true));
  let checked = 0;
  const siteIds = new Set<string>();

  for (const m of active) {
    const lastAt = m.lastCheckedAt;
    if (!shouldCheckMonitor(lastAt, m.intervalMinutes)) continue;
    await pingMonitor(m.id);
    siteIds.add(m.siteId);
    checked++;
  }

  for (const sid of siteIds) {
    await refreshSitePingCache(sid);
  }

  return { checked, sites: siteIds.size };
}

/** Scheduler nội bộ — ping mọi monitor active (mỗi 15 phút) */
export async function scheduledPingAll() {
  const active = await db.select().from(monitors).where(eq(monitors.isActive, true));
  const siteIds = new Set<string>();

  for (const m of active) {
    await pingMonitor(m.id);
    siteIds.add(m.siteId);
  }

  for (const sid of siteIds) {
    await refreshSitePingCache(sid);
  }

  return { checked: active.length, sites: siteIds.size };
}

async function refreshSitePingCache(siteId: string) {
  const siteMonitors = await getSiteMonitors(siteId);
  const active = siteMonitors.filter((x) => x.isActive);
  const summary = {
    siteId,
    checkedAt: new Date().toISOString(),
    monitors: active.map((m) => ({
      id: m.id,
      name: m.name,
      url: m.url,
      path: (() => {
        try {
          return new URL(m.url).pathname || "/";
        } catch {
          return "/";
        }
      })(),
      status: m.lastStatus ?? "unknown",
      responseMs: m.lastResponseMs,
      statusCode: m.lastStatusCode,
      ttfbMs: m.lastResponseMs,
      contentType: null,
      contentLength: null,
      finalUrl: m.url,
      error: m.lastError,
      metrics: { path: "/" },
    })),
    overall:
      active.length === 0
        ? "unknown"
        : active.every((m) => m.lastStatus === "up")
          ? "up"
          : active.some((m) => m.lastStatus === "up")
            ? "degraded"
            : "down",
  };
  await cacheSet(cacheKeys.sitePing(siteId), summary, CACHE_TTL.ping);
  await cacheDel(cacheKeys.siteDashboard(siteId));
}

export async function buildSitesOverview(userId: string) {
  const userSites = await getUserSites(userId);
  const items = [];

  for (const site of userSites) {
    const mons = await getSiteMonitors(site.id);
    const active = mons.filter((m) => m.isActive);
    const lastChecks = active
      .map((m) => m.lastCheckedAt?.getTime())
      .filter((t): t is number => t != null);
    const latencies = active
      .map((m) => m.lastResponseMs)
      .filter((x): x is number => x != null);

    items.push({
      siteId: site.id,
      name: site.name,
      domain: site.domain,
      baseUrl: site.baseUrl,
      monitorCount: active.length,
      overall:
        active.length === 0
          ? "unknown"
          : active.every((m) => m.lastStatus === "up")
            ? "up"
            : active.some((m) => m.lastStatus === "up")
              ? "degraded"
              : "down",
      lastCheckedAt:
        lastChecks.length > 0
          ? new Date(Math.max(...lastChecks)).toISOString()
          : null,
      avgLatencyMs:
        latencies.length > 0
          ? Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length)
          : null,
    });
  }

  return items;
}
