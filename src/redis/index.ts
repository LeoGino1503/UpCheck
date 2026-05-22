import Redis from "ioredis";

const url = process.env.REDIS_URL ?? "redis://localhost:6379";

export const redis = new Redis(url, {
  maxRetriesPerRequest: 3,
  lazyConnect: true,
});

export const CACHE_TTL = {
  ping: 60,
  dashboard: 120,
  scan: 300,
} as const;

export const cacheKeys = {
  sitePing: (siteId: string) => `site:${siteId}:ping`,
  siteDashboard: (siteId: string) => `site:${siteId}:dashboard`,
  scanProgress: (scanId: string) => `scan:${scanId}:progress`,
  rateLimit: (siteId: string, ip: string) => `rl:${siteId}:${ip}`,
};

export async function cacheGet<T>(key: string): Promise<T | null> {
  const raw = await redis.get(key);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export async function cacheSet(
  key: string,
  value: unknown,
  ttlSeconds: number
): Promise<void> {
  await redis.setex(key, ttlSeconds, JSON.stringify(value));
}

export async function cacheDel(key: string): Promise<void> {
  await redis.del(key);
}
