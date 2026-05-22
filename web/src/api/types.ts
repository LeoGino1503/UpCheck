export type User = {
  id: string;
  email: string;
  plan: string;
  name?: string | null;
  avatarUrl?: string | null;
  hasGoogle?: boolean;
};

export type Site = {
  id: string;
  userId: string;
  domain: string;
  name: string;
  baseUrl: string;
  createdAt: string;
};

export type Monitor = {
  id: string;
  siteId: string;
  name: string;
  url: string;
  intervalMinutes: number;
  isActive: boolean;
  lastStatus: string | null;
  lastResponseMs: number | null;
  lastError: string | null;
};

export type Dashboard = {
  siteId: string;
  domain: string;
  baseUrl: string;
  generatedAt: string;
  uptime: {
    overall: string;
    monitors: { name: string; url: string; status: string; responseMs: number | null }[];
  };
  security: {
    lastScanAt: string | null;
    riskScore: number | null;
    openFindings: number;
  };
  widgets: { id: string; title: string; value: string | number; unit?: string }[];
  endpoints?: EndpointMetric[];
};

export type ScanFinding = {
  id: string;
  type: string;
  severity: string;
  title: string;
  detail: string | null;
};

export type SecurityScan = {
  id: string;
  siteId: string;
  status: string;
  types: string[];
  riskScore: number | null;
  results?: {
    severityCounts?: {
      critical: number;
      high: number;
      medium: number;
      low: number;
      info: number;
    };
    securityScore?: number;
  };
  completedAt: string | null;
  createdAt: string;
};

export type ScanModuleMeta = {
  id: string;
  category: string;
  label: string;
  labelVi: string;
};

export type ScanCatalog = {
  modules: ScanModuleMeta[];
  presets: {
    quick: string[];
    standard: string[];
    full: string[];
    threats: string[];
  };
  categories: Record<string, string>;
  byCategory: Record<string, { label: string; modules: ScanModuleMeta[] }>;
};

export type LatencyPoint = {
  at: string;
  responseMs: number | null;
  status: "up" | "down";
};

export type LatencySeries = {
  monitorId: string;
  name: string;
  url: string;
  points: LatencyPoint[];
};

export type SiteOverview = {
  siteId: string;
  name: string;
  domain: string;
  baseUrl: string;
  monitorCount: number;
  overall: string;
  lastCheckedAt: string | null;
  avgLatencyMs: number | null;
};

export type PingScheduler = {
  enabled: boolean;
  intervalMinutes: number;
  lastRun: string | null;
  nextRun: string | null;
  lastChecked: number;
  lastSites: number;
  running: boolean;
};

export type EndpointMetric = {
  monitorId: string;
  name: string;
  url: string;
  path: string;
  status: string;
  lastCheck: string | null;
  current: {
    responseMs: number | null;
    statusCode: number | null;
    contentType: string | null;
    contentLength: number | null;
    ttfbMs: number | null;
    error: string | null;
  };
  stats24h: {
    checks: number;
    uptimePercent: number;
    avgMs: number | null;
    minMs: number | null;
    maxMs: number | null;
    p95Ms: number | null;
  };
};

export const SCAN_PRESETS_UI = [
  { id: "quick", label: "Quick (7 modules)" },
  { id: "standard", label: "Standard (16 modules)" },
  { id: "threats", label: "Threats — phishing, RCE, AI… (17)" },
  { id: "full", label: "Full scan (36 modules)" },
] as const;
