import { Hono } from "hono";
import { cronPingAll } from "../services/site-service.js";

const cron = new Hono();

cron.get("/ping", async (c) => {
  const auth = c.req.header("authorization");
  const secret = process.env.CRON_SECRET;
  if (!secret || auth !== `Bearer ${secret}`) {
    return c.json({ error: "Unauthorized" }, 401);
  }
  const result = await cronPingAll();
  return c.json({ ...result, timestamp: new Date().toISOString() });
});

export default cron;
