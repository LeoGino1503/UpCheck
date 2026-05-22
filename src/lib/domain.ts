import { z } from "zod";

export type ParsedSiteTarget = {
  /** Hiển thị: host hoặc host:port */
  domain: string;
  /** Hostname không port — dùng DNS scan */
  hostname: string;
  port: number | null;
  protocol: "http" | "https";
  baseUrl: string;
};

const HOSTNAME_RE =
  /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i;
const LOCALHOST_RE = /^localhost$/i;
const SIMPLE_HOST_RE = /^[a-z0-9][a-z0-9.-]*[a-z0-9]$/i;

function isValidHostname(host: string): boolean {
  if (LOCALHOST_RE.test(host)) return true;
  if (HOSTNAME_RE.test(host)) return true;
  if (SIMPLE_HOST_RE.test(host) && host.includes(".")) return true;
  // IP address
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
  return false;
}

/**
 * Parse domain, URL, hoặc host:port
 * VD: quanlychayrung.estec.vn:5632
 *     http://quanlychayrung.estec.vn:5632/
 */
export function parseSiteTarget(input: string): ParsedSiteTarget {
  const raw = input.trim();
  if (!raw) throw new z.ZodError([{ code: "custom", message: "Domain không được trống", path: [] }]);

  let protocol: "http" | "https" = "https";
  let hostPart = raw;
  let pathname = "";

  try {
    if (/^https?:\/\//i.test(raw)) {
      const u = new URL(raw);
      protocol = u.protocol === "http:" ? "http" : "https";
      hostPart = u.host; // includes port
      pathname = u.pathname;
    } else {
      // host:port/path without scheme
      const slash = raw.indexOf("/");
      const hostAndMaybePort = slash >= 0 ? raw.slice(0, slash) : raw;
      pathname = slash >= 0 ? raw.slice(slash) : "";
      hostPart = hostAndMaybePort.replace(/^www\./i, "");
    }
  } catch {
    throw new z.ZodError([{ code: "custom", message: "URL không hợp lệ", path: [] }]);
  }

  hostPart = hostPart.toLowerCase().replace(/^www\./, "");

  let hostname = hostPart;
  let port: number | null = null;

  // IPv6 not supported in this simple parser
  if (hostPart.startsWith("[")) {
    throw new z.ZodError([{ code: "custom", message: "IPv6 chưa hỗ trợ", path: [] }]);
  }

  const colonIdx = hostPart.lastIndexOf(":");
  if (colonIdx > 0) {
    const maybePort = hostPart.slice(colonIdx + 1);
    if (/^\d+$/.test(maybePort)) {
      port = parseInt(maybePort, 10);
      hostname = hostPart.slice(0, colonIdx);
      if (port < 1 || port > 65535) {
        throw new z.ZodError([{ code: "custom", message: "Port không hợp lệ (1-65535)", path: [] }]);
      }
    }
  }

  if (!isValidHostname(hostname)) {
    throw new z.ZodError([{ code: "custom", message: "Domain không hợp lệ", path: [] }]);
  }

  const defaultPort = protocol === "https" ? 443 : 80;
  const baseUrl =
    port && port !== defaultPort
      ? `${protocol}://${hostname}:${port}`
      : `${protocol}://${hostname}`;

  const domain = port && port !== defaultPort ? `${hostname}:${port}` : hostname;

  return {
    domain,
    hostname,
    port,
    protocol,
    baseUrl: baseUrl.replace(/\/$/, "") || baseUrl,
  };
}

/** @deprecated use parseSiteTarget */
export function normalizeDomain(input: string): string {
  return parseSiteTarget(input).domain;
}

export function domainToBaseUrl(input: string): string {
  return parseSiteTarget(input).baseUrl;
}

export function normalizeUrl(url: string, baseUrl: string): string {
  const trimmed = url.trim();
  if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
    return new URL(trimmed).href;
  }
  return new URL(trimmed.startsWith("/") ? trimmed : `/${trimmed}`, baseUrl).href;
}
