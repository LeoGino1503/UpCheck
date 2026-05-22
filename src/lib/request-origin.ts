/** Origin từ request — hỗ trợ LAN (vd. http://192.168.4.35:3000) */
export function getOriginFromRequest(req: {
  header: (name: string) => string | undefined;
  url: string;
}): string {
  const origin = req.header("origin");
  if (origin) return origin.replace(/\/$/, "");

  const host = req.header("host");
  if (host) {
    const forwarded = req.header("x-forwarded-proto");
    const proto =
      forwarded ??
      (host.includes("localhost") ||
      host.startsWith("127.") ||
      /^192\.168\.\d+\.\d+/.test(host.split(":")[0] ?? "")
        ? "http"
        : "https");
    return `${proto}://${host}`.replace(/\/$/, "");
  }

  try {
    return new URL(req.url).origin;
  } catch {
    return (process.env.WEB_ORIGIN ?? "http://localhost:3000").replace(/\/$/, "");
  }
}

export function getApiBaseFromRequest(req: {
  header: (name: string) => string | undefined;
  url: string;
}): string {
  return process.env.API_URL?.replace(/\/$/, "") || getOriginFromRequest(req);
}
