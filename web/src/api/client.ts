const API_KEY_KEY = "upcheck_api_key";

export function getApiKey(): string | null {
  return localStorage.getItem(API_KEY_KEY);
}

export function setApiKey(key: string) {
  localStorage.setItem(API_KEY_KEY, key);
}

export function clearApiKey() {
  localStorage.removeItem(API_KEY_KEY);
}

async function request<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const key = getApiKey();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string>),
  };
  if (key) headers.Authorization = `Bearer ${key}`;

  const res = await fetch(path, { ...options, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error ?? `HTTP ${res.status}`);
  }
  return data as T;
}

export const api = {
  signup: (email: string, password: string) =>
    request<{ user: import("./types.js").User; token: string }>(
      "/api/v1/auth/signup",
      { method: "POST", body: JSON.stringify({ email, password }) }
    ),

  login: (email: string, password: string) =>
    request<{ user: import("./types.js").User; token: string }>(
      "/api/v1/auth/login",
      { method: "POST", body: JSON.stringify({ email, password }) }
    ),

  googleConfig: () =>
    request<{ enabled: boolean; clientId: string | null }>("/api/v1/auth/google/config"),

  googleLogin: (credential: string) =>
    request<{
      user: import("./types.js").User;
      token: string;
      isNew: boolean;
    }>("/api/v1/auth/google", {
      method: "POST",
      body: JSON.stringify({ credential }),
    }),

  me: () => request<{ user: import("./types.js").User }>("/api/v1/auth/me"),

  sites: () => request<{ sites: import("./types.js").Site[] }>("/api/v1/sites"),

  sitesOverview: () =>
    request<{
      overview: import("./types.js").SiteOverview[];
      scheduler: import("./types.js").PingScheduler;
    }>("/api/v1/sites/overview"),

  pingScheduler: () =>
    request<{ scheduler: import("./types.js").PingScheduler }>(
      "/api/v1/sites/ping-scheduler"
    ),

  latencyChart: (siteId: string, hours = 24) =>
    request<{
      siteId: string;
      hours: number;
      series: import("./types.js").LatencySeries[];
      scheduler: import("./types.js").PingScheduler;
    }>(`/api/v1/sites/${siteId}/latency?hours=${hours}`),

  createSite: (domain: string, name?: string) =>
    request<{ site: import("./types.js").Site; dashboard: import("./types.js").Dashboard }>(
      "/api/v1/sites",
      { method: "POST", body: JSON.stringify({ domain, name }) }
    ),

  getSite: (id: string) =>
    request<{ site: import("./types.js").Site; monitors: import("./types.js").Monitor[] }>(
      `/api/v1/sites/${id}`
    ),

  deleteSite: (id: string) =>
    request<{ ok: boolean }>(`/api/v1/sites/${id}`, { method: "DELETE" }),

  ping: (id: string) =>
    request<{
      overall: string;
      monitors: { name: string; url: string; status: string; responseMs: number | null }[];
      checkedAt: string;
    }>(`/api/v1/sites/${id}/ping`, { method: "POST" }),

  status: (id: string, fresh = false) =>
    request<{
      site: { id: string; domain: string; baseUrl: string };
      overall: string;
      monitors: { name: string; url: string; status: string; responseMs: number | null }[];
      cached?: boolean;
    }>(`/api/v1/sites/${id}/status${fresh ? "?fresh=1" : ""}`),

  dashboard: (id: string) =>
    request<{ dashboard: import("./types.js").Dashboard }>(`/api/v1/sites/${id}/dashboard`),

  metrics: (siteId: string, hours = 24) =>
    request<{ endpoints: import("./types.js").EndpointMetric[] }>(
      `/api/v1/sites/${siteId}/metrics?hours=${hours}`
    ),

  plans: () =>
    request<{ plans: unknown[] }>("/api/v1/plans"),

  addMonitor: (siteId: string, name: string, url: string) =>
    request<{ monitor: import("./types.js").Monitor }>(
      `/api/v1/sites/${siteId}/monitors`,
      { method: "POST", body: JSON.stringify({ name, url }) }
    ),

  securityCatalog: () =>
    request<import("./types.js").ScanCatalog>("/api/v1/security/catalog"),

  securityScan: (
    siteId: string,
    opts: { types?: string[]; preset?: "quick" | "standard" | "full" }
  ) =>
    request<{ scanId: string; message: string; types: string[] }>(
      `/api/v1/sites/${siteId}/security/scan`,
      { method: "POST", body: JSON.stringify(opts) }
    ),

  getScan: (scanId: string) =>
    request<{
      scan: import("./types.js").SecurityScan;
      findings: import("./types.js").ScanFinding[];
    }>(`/api/v1/security/scans/${scanId}`),

  listScans: (siteId: string) =>
    request<{ scans: import("./types.js").SecurityScan[] }>(
      `/api/v1/sites/${siteId}/security/scans`
    ),
};
