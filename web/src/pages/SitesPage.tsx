import { useCallback, useEffect, useState } from "react";
import { Link, Navigate } from "react-router-dom";
import { api } from "../api/client";
import type { PingScheduler, Site, SiteOverview } from "../api/types";
import { PingSchedulerBadge } from "../components/PingSchedulerBadge";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";

export function SitesPage() {
  const { user, loading: authLoading } = useAuth();
  const [sites, setSites] = useState<Site[]>([]);
  const [overview, setOverview] = useState<SiteOverview[]>([]);
  const [scheduler, setScheduler] = useState<PingScheduler | null>(null);
  const [domain, setDomain] = useState("");
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const { overview: ov, scheduler: sch } = await api.sitesOverview();
      setOverview(ov);
      setScheduler(sch);
      setSites(
        ov.map((o) => ({
          id: o.siteId,
          userId: "",
          domain: o.domain,
          name: o.name,
          baseUrl: o.baseUrl,
          createdAt: "",
        }))
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : "Lỗi tải sites");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (user) load();
  }, [user, load]);

  useEffect(() => {
    if (!user) return;
    const id = setInterval(() => load(), 60_000);
    return () => clearInterval(id);
  }, [user, load]);

  if (!authLoading && !user) return <Navigate to="/login" replace />;

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setCreating(true);
    setError("");
    try {
      await api.createSite(domain, name || undefined);
      setDomain("");
      setName("");
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Tạo site thất bại");
    } finally {
      setCreating(false);
    }
  }

  async function handleDelete(id: string) {
    if (!confirm("Xóa site và toàn bộ dữ liệu?")) return;
    await api.deleteSite(id);
    await load();
  }

  const overviewById = Object.fromEntries(overview.map((o) => [o.siteId, o]));

  return (
    <div className="page">
      <div className="page-header">
        <h1>Sites của bạn</h1>
        <p>Nhập domain — ping tự động mỗi 15 phút, biểu đồ latency trên dashboard</p>
      </div>

      <PingSchedulerBadge scheduler={scheduler} />

      <form className="card form-row" onSubmit={handleCreate}>
        <input
          placeholder="example.com hoặc http://host:5632"
          value={domain}
          onChange={(e) => setDomain(e.target.value)}
          required
        />
        <input
          placeholder="Tên (tuỳ chọn)"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <button type="submit" className="btn-primary" disabled={creating}>
          + Thêm site
        </button>
      </form>

      {error && <p className="error">{error}</p>}

      {loading ? (
        <p className="muted">Đang tải…</p>
      ) : sites.length === 0 ? (
        <div className="card empty">Chưa có site. Thêm domain ở trên.</div>
      ) : (
        <ul className="site-list">
          {sites.map((s) => {
            const ov = overviewById[s.id];
            return (
              <li key={s.id} className="card site-item">
                <div className="site-info">
                  <div className="site-info-top">
                    <Link to={`/sites/${s.id}`} className="site-name">
                      {s.name}
                    </Link>
                    {ov && <StatusBadge status={ov.overall} />}
                  </div>
                  <span className="domain">{s.domain}</span>
                  <code className="url">{s.baseUrl}</code>
                  {ov && (
                    <p className="site-ping-meta muted">
                      {ov.monitorCount} endpoint
                      {ov.avgLatencyMs != null && <> · {ov.avgLatencyMs} ms</>}
                      {ov.lastCheckedAt && (
                        <>
                          {" "}
                          · Ping{" "}
                          {new Date(ov.lastCheckedAt).toLocaleString("vi-VN", {
                            hour: "2-digit",
                            minute: "2-digit",
                            day: "2-digit",
                            month: "2-digit",
                          })}
                        </>
                      )}
                    </p>
                  )}
                </div>
                <div className="site-actions">
                  <Link to={`/sites/${s.id}`} className="btn-primary">
                    Dashboard
                  </Link>
                  <button
                    type="button"
                    className="btn-danger"
                    onClick={() => handleDelete(s.id)}
                  >
                    Xóa
                  </button>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
