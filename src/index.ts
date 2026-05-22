import "dotenv/config";
import { serve } from "@hono/node-server";
import { serveStatic } from "@hono/node-server/serve-static";
import { Hono } from "hono";
import { cors } from "hono/cors";
import { logger } from "hono/logger";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { redis } from "./redis/index.js";
import auth from "./routes/auth.js";
import sites from "./routes/sites.js";
import security from "./routes/security.js";
import cron from "./routes/cron.js";
import plans from "./routes/plans.js";
import { startPingScheduler } from "./lib/scheduler.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDist = path.join(__dirname, "../web/dist");
const hasWebUI = fs.existsSync(path.join(webDist, "index.html"));

const app = new Hono();

app.use("*", logger());
const corsOrigins = [
  "http://localhost:5173",
  "http://127.0.0.1:5173",
  "http://localhost:3000",
  process.env.WEB_ORIGIN ?? "",
  process.env.API_URL ?? "",
].filter(Boolean);

app.use(
  "*",
  cors({
    origin: (origin) => {
      if (!origin) return corsOrigins[0] ?? "http://localhost:3000";
      if (corsOrigins.includes(origin)) return origin;
      if (
        /^https?:\/\/(localhost|127\.0\.0\.1|192\.168\.\d{1,3}\.\d{1,3})(:\d+)?$/.test(
          origin
        )
      ) {
        return origin;
      }
      return corsOrigins[0] ?? origin;
    },
    allowHeaders: ["Content-Type", "Authorization"],
  })
);

if (!hasWebUI) {
  app.get("/", (c) =>
    c.json({
      name: "UpCheck API",
      version: "0.2.0",
      webui: "Chạy: cd web && npm run build — hoặc npm run dev:web",
      docs: {
        signup: "POST /api/v1/auth/signup { email, password }",
        login: "POST /api/v1/auth/login { email, password }",
        google: "GET /api/v1/auth/google",
        googleCallback: "GET /api/v1/auth/google/callback",
        sites: "POST /api/v1/sites { domain, name? }",
        ping: "POST /api/v1/sites/:id/ping",
        dashboard: "GET /api/v1/sites/:id/dashboard",
        securityScan: "POST /api/v1/sites/:id/security/scan { types[] }",
      },
    })
  );
}

app.get("/health", async (c) => {
  let redisOk = false;
  let dbOk = false;
  try {
    await redis.ping();
    redisOk = true;
  } catch {
    redisOk = false;
  }
  try {
    const { db } = await import("./db/index.js");
    const { sql } = await import("drizzle-orm");
    await db.execute(sql`select 1`);
    dbOk = true;
  } catch {
    dbOk = false;
  }
  const ok = redisOk && dbOk;
  return c.json(
    { status: ok ? "ok" : "degraded", postgres: dbOk, redis: redisOk },
    ok ? 200 : 503
  );
});

const v1 = new Hono();
v1.route("/auth", auth);
v1.route("/plans", plans);
v1.route("/sites", sites);
v1.route("/security", security);
v1.route("/cron", cron);

app.route("/api/v1", v1);

if (hasWebUI) {
  app.use("/assets/*", serveStatic({ root: webDist }));
  app.use("/*", serveStatic({ root: webDist }));
  app.get("*", serveStatic({ path: path.join(webDist, "index.html") }));
}

const port = Number(process.env.PORT ?? 3000);

async function main() {
  await redis.connect().catch(() => {
    console.warn("Redis chưa sẵn sàng — cache tạm tắt");
  });

  startPingScheduler();

  const server = serve({ fetch: app.fetch, port }, (info) => {
    console.log(`UpCheck API http://localhost:${info.port}`);
    if (hasWebUI) console.log(`Web UI      http://localhost:${info.port}`);
    else console.log(`Web UI dev  http://localhost:5173 (npm run dev:web)`);
  });

  server.on("error", (err: NodeJS.ErrnoException) => {
    if (err.code === "EADDRINUSE") {
      console.error(
        `Port ${port} đang được dùng. Chạy: kill $(lsof -t -i:${port}) hoặc đổi PORT trong .env`
      );
      process.exit(1);
    }
    throw err;
  });
}

main().catch(console.error);
