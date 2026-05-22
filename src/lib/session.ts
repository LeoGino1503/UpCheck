import { createHmac, timingSafeEqual } from "crypto";

const PREFIX = "upt_";

function secret(): string {
  return process.env.AUTH_SECRET ?? "dev-secret";
}

export function signSessionToken(userId: string, ttlDays = 7): string {
  const exp = Math.floor(Date.now() / 1000) + ttlDays * 86400;
  const payloadB64 = Buffer.from(JSON.stringify({ sub: userId, exp })).toString(
    "base64url"
  );
  const sig = createHmac("sha256", secret()).update(payloadB64).digest("base64url");
  return `${PREFIX}${payloadB64}.${sig}`;
}

export function verifySessionToken(
  token: string
): { userId: string } | null {
  if (!token.startsWith(PREFIX)) return null;
  const rest = token.slice(PREFIX.length);
  const dot = rest.lastIndexOf(".");
  if (dot < 0) return null;
  const payloadB64 = rest.slice(0, dot);
  const sig = rest.slice(dot + 1);
  const expected = createHmac("sha256", secret())
    .update(payloadB64)
    .digest("base64url");
  try {
    if (
      sig.length !== expected.length ||
      !timingSafeEqual(Buffer.from(sig), Buffer.from(expected))
    ) {
      return null;
    }
  } catch {
    return null;
  }
  let payload: { sub: string; exp: number };
  try {
    payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8"));
  } catch {
    return null;
  }
  if (!payload.sub || payload.exp < Math.floor(Date.now() / 1000)) return null;
  return { userId: payload.sub };
}

export function isSessionToken(token: string): boolean {
  return token.startsWith(PREFIX);
}
