import { Hono } from "hono";
import { z } from "zod";
import { requireAuth } from "../middleware/auth.js";
import type { AppVariables } from "../types/hono.js";
import {
  createSite,
  getUserSites,
  getSiteForUser,
  deleteSite,
  addMonitor,
  getSiteMonitors,
  pingSite,
  getSiteStatus,
  buildDashboard,
  buildSitesOverview,
  startSecurityScan,
  getScan,
} from "../services/site-service.js";
import {
  getSiteEndpointMetrics,
  getMonitorHistory,
  getSiteLatencyChart,
} from "../services/metrics-service.js";
import { getSchedulerStatus } from "../lib/scheduler.js";
import {
  SCAN_PRESETS,
  normalizeScanTypes,
  type ScanTypeId,
} from "../lib/scan-catalog.js";
import { db } from "../db/index.js";
import { securityScans } from "../db/schema.js";
import { eq, desc } from "drizzle-orm";

const sites = new Hono<{ Variables: AppVariables }>();

sites.use("*", requireAuth);

sites.post("/", async (c) => {
  const user = c.get("user");
  try {
    const body = await c.req.json();
    const input = z
      .object({
        domain: z.string().min(3),
        name: z.string().optional(),
      })
      .parse(body);

    const site = await createSite(user.id, input);
    if ("error" in site) return c.json({ error: site.error }, 403);
    await pingSite(site.id);
    const dashboard = await buildDashboard(site.id);

    return c.json({ site, dashboard }, 201);
  } catch (e) {
    if (e instanceof z.ZodError) {
      const msg = e.issues[0]?.message ?? "Dữ liệu không hợp lệ";
      return c.json({ error: msg }, 400);
    }
    throw e;
  }
});

sites.get("/", async (c) => {
  const user = c.get("user");
  const list = await getUserSites(user.id);
  return c.json({ sites: list });
});

sites.get("/overview", async (c) => {
  const user = c.get("user");
  const overview = await buildSitesOverview(user.id);
  const scheduler = getSchedulerStatus();
  return c.json({ overview, scheduler });
});

sites.get("/ping-scheduler", (c) => {
  return c.json({ scheduler: getSchedulerStatus() });
});

sites.get("/:siteId/latency", async (c) => {
  const user = c.get("user");
  const site = await getSiteForUser(c.req.param("siteId"), user.id);
  if (!site) return c.json({ error: "Not found" }, 404);
  const hours = Math.min(168, Math.max(1, Number(c.req.query("hours") ?? 24)));
  const chart = await getSiteLatencyChart(site.id, hours);
  return c.json({ siteId: site.id, scheduler: getSchedulerStatus(), ...chart });
});

sites.get("/:siteId", async (c) => {
  const user = c.get("user");
  const site = await getSiteForUser(c.req.param("siteId"), user.id);
  if (!site) return c.json({ error: "Not found" }, 404);
  const monitors = await getSiteMonitors(site.id);
  return c.json({ site, monitors });
});

sites.delete("/:siteId", async (c) => {
  const user = c.get("user");
  const ok = await deleteSite(c.req.param("siteId"), user.id);
  if (!ok) return c.json({ error: "Not found" }, 404);
  return c.json({ ok: true });
});

sites.post("/:siteId/monitors", async (c) => {
  const user = c.get("user");
  const body = await c.req.json();
  const input = z
    .object({
      name: z.string().min(1),
      url: z.string().min(1),
      intervalMinutes: z.number().int().min(5).max(1440).optional(),
    })
    .parse(body);

  const monitor = await addMonitor(c.req.param("siteId"), user.id, input);
  if (!monitor) return c.json({ error: "Site not found" }, 404);
  if ("error" in monitor) return c.json({ error: monitor.error }, 403);
  return c.json({ monitor }, 201);
});

sites.get("/:siteId/metrics", async (c) => {
  const user = c.get("user");
  const site = await getSiteForUser(c.req.param("siteId"), user.id);
  if (!site) return c.json({ error: "Not found" }, 404);
  const hours = Number(c.req.query("hours") ?? 24);
  const endpoints = await getSiteEndpointMetrics(site.id, hours);
  return c.json({ siteId: site.id, hours, endpoints });
});

sites.get("/:siteId/monitors/:monitorId/history", async (c) => {
  const user = c.get("user");
  const site = await getSiteForUser(c.req.param("siteId"), user.id);
  if (!site) return c.json({ error: "Not found" }, 404);
  const limit = Number(c.req.query("limit") ?? 50);
  const history = await getMonitorHistory(c.req.param("monitorId"), limit);
  return c.json({ history });
});

sites.get("/:siteId/monitors", async (c) => {
  const user = c.get("user");
  const site = await getSiteForUser(c.req.param("siteId"), user.id);
  if (!site) return c.json({ error: "Not found" }, 404);
  const monitors = await getSiteMonitors(site.id);
  return c.json({ monitors });
});

sites.post("/:siteId/ping", async (c) => {
  const user = c.get("user");
  const site = await getSiteForUser(c.req.param("siteId"), user.id);
  if (!site) return c.json({ error: "Not found" }, 404);
  const result = await pingSite(site.id);
  return c.json(result);
});

sites.get("/:siteId/status", async (c) => {
  const user = c.get("user");
  const site = await getSiteForUser(c.req.param("siteId"), user.id);
  if (!site) return c.json({ error: "Not found" }, 404);
  const force = c.req.query("fresh") === "1";
  const status = await getSiteStatus(site.id, force);
  return c.json({ site: { id: site.id, domain: site.domain, baseUrl: site.baseUrl }, ...status });
});

sites.get("/:siteId/dashboard", async (c) => {
  const user = c.get("user");
  const site = await getSiteForUser(c.req.param("siteId"), user.id);
  if (!site) return c.json({ error: "Not found" }, 404);
  const dashboard = await buildDashboard(site.id);
  return c.json({ dashboard });
});

sites.post("/:siteId/security/scan", async (c) => {
  const user = c.get("user");
  const site = await getSiteForUser(c.req.param("siteId"), user.id);
  if (!site) return c.json({ error: "Not found" }, 404);

  const body = await c.req.json().catch(() => ({}));
  const input = z
    .object({
      preset: z.enum(["quick", "standard", "full", "threats"]).optional(),
      types: z.array(z.string()).optional(),
    })
    .parse(body);

  let types: ScanTypeId[];
  if (input.preset) {
    types = [...SCAN_PRESETS[input.preset]];
  } else if (input.types?.length) {
    types = normalizeScanTypes(input.types);
    if (types.length === 0) {
      return c.json({ error: "Không có scan type hợp lệ" }, 400);
    }
  } else {
    types = [...SCAN_PRESETS.standard];
  }

  const scanId = await startSecurityScan(site.id, types);
  return c.json(
    {
      scanId,
      message: "Scan đang chạy — poll GET /api/v1/security/scans/:scanId",
      types,
      preset: input.preset,
    },
    202
  );
});

sites.get("/:siteId/security/scans", async (c) => {
  const user = c.get("user");
  const site = await getSiteForUser(c.req.param("siteId"), user.id);
  if (!site) return c.json({ error: "Not found" }, 404);

  const scans = await db
    .select()
    .from(securityScans)
    .where(eq(securityScans.siteId, site.id))
    .orderBy(desc(securityScans.createdAt))
    .limit(20);

  return c.json({ scans });
});

export default sites;
