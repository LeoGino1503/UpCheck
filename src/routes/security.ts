import { Hono } from "hono";
import { z } from "zod";
import { requireAuth } from "../middleware/auth.js";
import type { AppVariables } from "../types/hono.js";
import { getScan, getSiteForUser } from "../services/site-service.js";
import {
  SCAN_MODULES,
  SCAN_PRESETS,
  SCAN_TYPE_IDS,
  CATEGORY_LABELS,
  getModulesByCategory,
  normalizeScanTypes,
} from "../lib/scan-catalog.js";

const security = new Hono<{ Variables: AppVariables }>();

security.get("/catalog", (c) => {
  const byCategory = Object.fromEntries(
    [...getModulesByCategory()].map(([cat, mods]) => [
      cat,
      { label: CATEGORY_LABELS[cat], modules: mods },
    ])
  );
  return c.json({
    modules: SCAN_MODULES,
    presets: SCAN_PRESETS,
    categories: CATEGORY_LABELS,
    byCategory,
  });
});

security.use("*", requireAuth);

security.get("/scans/:scanId", async (c) => {
  const user = c.get("user");
  const data = await getScan(c.req.param("scanId"));
  if (!data) return c.json({ error: "Not found" }, 404);

  const site = await getSiteForUser(data.scan.siteId, user.id);
  if (!site) return c.json({ error: "Forbidden" }, 403);

  return c.json(data);
});

export default security;
