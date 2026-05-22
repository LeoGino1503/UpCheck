import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import type {
  Dashboard,
  EndpointMetric,
  LatencySeries,
  Monitor,
  PingScheduler,
  ScanCatalog,
  ScanFinding,
  SecurityScan,
} from "../api/types";
import { SCAN_PRESETS_UI } from "../api/types";
import { EndpointMetricsTable } from "../components/EndpointMetricsTable";
import { LatencyChart } from "../components/LatencyChart";
import { PingSchedulerBadge } from "../components/PingSchedulerBadge";
import { SeverityBadge, SeverityCounts } from "../components/SeverityCounts";
import { StatusBadge } from "../components/StatusBadge";
import type { Site } from "../api/types";

export function SiteDetailPage() {
  const { siteId } = useParams<{ siteId: string }>();
  const [site, setSite] = useState<Site | null>(null);
  const [monitors, setMonitors] = useState<Monitor[]>([]);
  const [dashboard, setDashboard] = useState<Dashboard | null>(null);
  const [endpoints, setEndpoints] = useState<EndpointMetric[]>([]);
  const [latencySeries, setLatencySeries] = useState<LatencySeries[]>([]);
  const [chartHours, setChartHours] = useState(24);
  const [chartMonitor, setChartMonitor] = useState<string>("all");
  const [scheduler, setScheduler] = useState<PingScheduler | null>(null);
  const [scans, setScans] = useState<SecurityScan[]>([]);
  const [findings, setFindings] = useState<ScanFinding[]>([]);
  const [catalog, setCatalog] = useState<ScanCatalog | null>(null);
  const [selectedTypes, setSelectedTypes] = useState<string[]>([]);
  const [lastSeverity, setLastSeverity] = useState<SecurityScan["results"]>(undefined);
  const [error, setError] = useState("");
  const [pinging, setPinging] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [monName, setMonName] = useState("");
  const [monUrl, setMonUrl] = useState("");

  const load = useCallback(async () => {
    if (!siteId) return;
    try {
      const [siteRes, dashRes, scansRes, metricsRes, latencyRes] = await Promise.all([
        api.getSite(siteId),
        api.dashboard(siteId),
        api.listScans(siteId),
        api.metrics(siteId, 24),
        api.latencyChart(siteId, chartHours),
      ]);
      setSite(siteRes.site);
      setMonitors(siteRes.monitors);
      setDashboard(dashRes.dashboard);
      setEndpoints(metricsRes.endpoints);
      setLatencySeries(latencyRes.series);
      setScheduler(latencyRes.scheduler);
      setScans(scansRes.scans);
      if (scansRes.scans[0]?.status === "completed") {
        const detail = await api.getScan(scansRes.scans[0].id);
        setFindings(detail.findings);
        setLastSeverity(scansRes.scans[0].results);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Lỗi tải dữ liệu");
    }
  }, [siteId, chartHours]);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    if (!siteId) return;
    const id = setInterval(() => load(), 60_000);
    return () => clearInterval(id);
  }, [siteId, load]);

  useEffect(() => {
    api.securityCatalog().then((c) => {
      setCatalog(c);
      if (selectedTypes.length === 0) setSelectedTypes([...c.presets.standard]);
    }).catch(() => {});
  }, []);

  async function handlePing() {
    if (!siteId) return;
    setPinging(true);
    try {
      await api.ping(siteId);
      const [{ dashboard: d }, metricsRes, latencyRes, s] = await Promise.all([
        api.dashboard(siteId),
        api.metrics(siteId, 24),
        api.latencyChart(siteId, chartHours),
        api.getSite(siteId),
      ]);
      setDashboard(d);
      setEndpoints(metricsRes.endpoints);
      setLatencySeries(latencyRes.series);
      setScheduler(latencyRes.scheduler);
      setMonitors(s.monitors);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Ping thất bại");
    } finally {
      setPinging(false);
    }
  }

  async function handleScan() {
    if (!siteId) return;
    setScanning(true);
    setError("");
    try {
      const { scanId } = await api.securityScan(siteId, { types: selectedTypes });
      let attempts = 0;
      const poll = async () => {
        const data = await api.getScan(scanId);
        if (data.scan.status === "completed" || data.scan.status === "failed") {
          setFindings(data.findings);
          await load();
          setScanning(false);
          return;
        }
        if (++attempts < 30) setTimeout(poll, 1000);
        else setScanning(false);
      };
      await poll();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Scan thất bại");
      setScanning(false);
    }
  }

  async function handleAddMonitor(e: React.FormEvent) {
    e.preventDefault();
    if (!siteId) return;
    setError("");
    try {
      await api.addMonitor(siteId, monName, monUrl);
      setMonName("");
      setMonUrl("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Thêm monitor thất bại");
    }
  }

  function toggleType(id: string) {
    setSelectedTypes((prev) =>
      prev.includes(id) ? prev.filter((t) => t !== id) : [...prev, id]
    );
  }

  function applyPreset(preset: "quick" | "standard" | "full" | "threats") {
    if (catalog) setSelectedTypes([...catalog.presets[preset]]);
  }

  function selectCategory(cat: string) {
    if (!catalog?.byCategory[cat]) return;
    const ids = catalog.byCategory[cat].modules.map((m) => m.id);
    setSelectedTypes((prev) => {
      const allSelected = ids.every((id) => prev.includes(id));
      if (allSelected) return prev.filter((id) => !ids.includes(id));
      return [...new Set([...prev, ...ids])];
    });
  }

  if (!site) {
    return (
      <div className="page">
        <p className="muted">{error || "Đang tải…"}</p>
      </div>
    );
  }

  return (
    <div className="page">
      <Link to="/sites" className="back">
        ← Sites
      </Link>

      <div className="page-header row">
        <div>
          <h1>{site.name}</h1>
          <p className="domain-lg">{site.domain}</p>
        </div>
        <div className="header-actions">
          <StatusBadge status={dashboard?.uptime.overall} />
          <button
            type="button"
            className="btn-primary"
            onClick={handlePing}
            disabled={pinging}
          >
            {pinging ? "Đang ping…" : "Ping ngay"}
          </button>
        </div>
      </div>

      {error && <p className="error">{error}</p>}

      <PingSchedulerBadge scheduler={scheduler} />

      {/* Uptime banner */}
      <section className="card banner">
        <h2>UP / DOWN</h2>
        <p className="muted">Target: {site.baseUrl}</p>
        <ul className="monitor-status-list">
          {dashboard?.uptime.monitors.map((m) => (
            <li key={m.url}>
              <span>{m.name}</span>
              <StatusBadge status={m.status} />
              {m.responseMs != null && <span className="ms">{m.responseMs} ms</span>}
            </li>
          ))}
        </ul>
      </section>

      <section className="card latency-section">
        <div className="latency-section-head">
          <div>
            <h2>Latency theo thời gian</h2>
            <p className="muted">
              Dữ liệu từ ping tự động mỗi 15 phút và ping thủ công · Cập nhật mỗi 60s
            </p>
          </div>
          <div className="latency-controls">
            <select
              value={chartHours}
              onChange={(e) => setChartHours(Number(e.target.value))}
              aria-label="Khoảng thời gian"
            >
              <option value={6}>6 giờ</option>
              <option value={24}>24 giờ</option>
              <option value={48}>48 giờ</option>
              <option value={168}>7 ngày</option>
            </select>
            <select
              value={chartMonitor}
              onChange={(e) => setChartMonitor(e.target.value)}
              aria-label="Endpoint"
            >
              <option value="all">Tất cả endpoints</option>
              {monitors.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.name}
                </option>
              ))}
            </select>
          </div>
        </div>
        <LatencyChart
          series={latencySeries}
          hours={chartHours}
          selectedMonitorId={chartMonitor}
        />
      </section>

      {/* Endpoint metrics */}
      <section className="card">
        <h2>Endpoint metrics (24h)</h2>
        <p className="muted">
          Path, HTTP status, latency, p95 và uptime % theo từng endpoint sau mỗi lần ping.
        </p>
        <EndpointMetricsTable
          endpoints={endpoints.length > 0 ? endpoints : dashboard?.endpoints ?? []}
        />
      </section>

      {/* Widgets */}
      {dashboard && (
        <section className="widgets">
          {dashboard.widgets.map((w) => (
            <div key={w.id} className="card widget">
              <p className="widget-label">{w.title}</p>
              <p className="widget-value">
                {w.value}
                {w.unit && <span className="unit">{w.unit}</span>}
              </p>
            </div>
          ))}
        </section>
      )}

      {/* Security */}
      <section className="card security-section">
        <h2>Kiểm tra an ninh</h2>
        <p className="muted">
          36 module mô phỏng (SQLi, XSS, SSRF, phishing, RCE, AI…) — chỉ domain bạn sở hữu
          (OWASP ZAP, Nuclei, OpenVAS).
        </p>

        <div className="preset-row">
          {SCAN_PRESETS_UI.map((p) => (
            <button
              key={p.id}
              type="button"
              className="btn-secondary"
              onClick={() => applyPreset(p.id)}
            >
              {p.label}
            </button>
          ))}
          <span className="muted">{selectedTypes.length} module đã chọn</span>
        </div>

        {catalog &&
          Object.entries(catalog.byCategory).map(([cat, group]) => (
            <div key={cat} className="scan-category">
              <div className="scan-category-head">
                <h3>{group.label}</h3>
                <button type="button" className="btn-ghost" onClick={() => selectCategory(cat)}>
                  Chọn/bỏ nhóm
                </button>
              </div>
              <div className="scan-types">
                {group.modules.map((t) => (
                  <label key={t.id} className="chip" title={t.id}>
                    <input
                      type="checkbox"
                      checked={selectedTypes.includes(t.id)}
                      onChange={() => toggleType(t.id)}
                    />
                    {t.labelVi}
                  </label>
                ))}
              </div>
            </div>
          ))}

        <button
          type="button"
          className="btn-primary"
          onClick={handleScan}
          disabled={scanning || selectedTypes.length === 0}
        >
          {scanning ? "Đang quét…" : `Chạy scan (${selectedTypes.length} modules)`}
        </button>

        {(dashboard?.security.riskScore != null || lastSeverity?.severityCounts) && (
          <div className="score-panel">
            {lastSeverity?.severityCounts && (
              <SeverityCounts counts={lastSeverity.severityCounts} />
            )}
            <p className="risk">
              Risk: <strong>{dashboard?.security.riskScore ?? "—"}</strong>/100
              {lastSeverity?.securityScore != null && (
                <>
                  {" "}
                  · Security score: <strong>{lastSeverity.securityScore}</strong>/100
                </>
              )}
            </p>
          </div>
        )}

        {findings.length > 0 && (
          <ul className="findings">
            {findings
              .sort((a, b) => {
                const order = ["critical", "high", "medium", "low", "info"];
                return order.indexOf(a.severity) - order.indexOf(b.severity);
              })
              .map((f) => (
                <li key={f.id} className={`finding severity-${f.severity}`}>
                  <div className="finding-head">
                    <SeverityBadge severity={f.severity} />
                    <span className="finding-type">{f.type}</span>
                  </div>
                  <strong>{f.title}</strong>
                  <p>{f.detail}</p>
                </li>
              ))}
          </ul>
        )}

        {scans.length > 0 && (
          <details className="scan-history">
            <summary>Lịch sử scan ({scans.length})</summary>
            <ul>
              {scans.map((s) => (
                <li key={s.id}>
                  {new Date(s.createdAt).toLocaleString("vi-VN")} — {s.status}
                  {s.riskScore != null && ` · risk ${s.riskScore}`}
                  {Array.isArray(s.types) && ` · ${s.types.length} modules`}
                </li>
              ))}
            </ul>
          </details>
        )}
      </section>

      {/* Monitors */}
      <section className="card">
        <h2>Monitors</h2>
        <form className="form-row" onSubmit={handleAddMonitor}>
          <input
            placeholder="Tên"
            value={monName}
            onChange={(e) => setMonName(e.target.value)}
            required
          />
          <input
            placeholder="/ hoặc URL đầy đủ"
            value={monUrl}
            onChange={(e) => setMonUrl(e.target.value)}
            required
          />
          <button type="submit" className="btn-secondary">
            + Thêm
          </button>
        </form>
        <ul className="monitor-list">
          {monitors.map((m) => (
            <li key={m.id}>
              <div>
                <strong>{m.name}</strong>
                <code>{m.url}</code>
              </div>
              <StatusBadge status={m.lastStatus} />
              {m.lastResponseMs != null && (
                <span className="ms">{m.lastResponseMs} ms</span>
              )}
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
