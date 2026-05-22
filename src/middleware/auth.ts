import type { Context, Next } from "hono";
import { getUserByApiKey, getUserById } from "../lib/auth.js";
import { isSessionToken, verifySessionToken } from "../lib/session.js";
import type { AppVariables } from "../types/hono.js";

export async function resolveUserFromBearer(
  bearer: string | null
): Promise<import("../db/schema.js").User | null> {
  if (!bearer) return null;
  if (isSessionToken(bearer)) {
    const session = verifySessionToken(bearer);
    if (!session) return null;
    return getUserById(session.userId);
  }
  return getUserByApiKey(bearer);
}

export async function requireAuth(
  c: Context<{ Variables: AppVariables }>,
  next: Next
) {
  const header = c.req.header("authorization");
  const key = header?.startsWith("Bearer ") ? header.slice(7).trim() : null;
  if (!key) {
    return c.json({ error: "Unauthorized — Bearer token required" }, 401);
  }
  const user = await resolveUserFromBearer(key);
  if (!user) {
    return c.json({ error: "Invalid or expired token" }, 401);
  }
  c.set("user", user);
  await next();
}
