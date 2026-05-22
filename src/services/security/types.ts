import type { ScanTypeId } from "../../lib/scan-catalog.js";

export type ScanType = ScanTypeId;

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type Finding = {
  type: ScanType;
  severity: Severity;
  title: string;
  detail: string;
  evidence?: Record<string, unknown>;
  remediation?: string;
};

export type ScanModuleResult = {
  type: ScanType;
  passed: boolean;
  findings: Finding[];
  durationMs: number;
};

export type SeverityCounts = {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
};

export type ScanSummary = {
  modules: ScanModuleResult[];
  riskScore: number;
  securityScore: number;
  severityCounts: SeverityCounts;
};
