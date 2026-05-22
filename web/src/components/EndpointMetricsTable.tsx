import type { EndpointMetric } from "../api/types";
import { StatusBadge } from "./StatusBadge";

export function EndpointMetricsTable({ endpoints }: { endpoints: EndpointMetric[] }) {
  if (endpoints.length === 0) {
    return <p className="muted">Chưa có endpoint. Thêm monitor để xem metrics.</p>;
  }

  return (
    <div className="metrics-table-wrap">
      <table className="metrics-table">
        <thead>
          <tr>
            <th>Endpoint</th>
            <th>Path</th>
            <th>Status</th>
            <th>Code</th>
            <th>Latency</th>
            <th>p95</th>
            <th>Uptime 24h</th>
            <th>Type</th>
          </tr>
        </thead>
        <tbody>
          {endpoints.map((e) => (
            <tr key={e.monitorId}>
              <td>
                <strong>{e.name}</strong>
                <code className="endpoint-url">{e.url}</code>
              </td>
              <td>
                <code>{e.path}</code>
              </td>
              <td>
                <StatusBadge status={e.status} />
              </td>
              <td>{e.current.statusCode ?? "—"}</td>
              <td>
                {e.current.responseMs != null ? `${e.current.responseMs} ms` : "—"}
              </td>
              <td>{e.stats24h.p95Ms != null ? `${e.stats24h.p95Ms} ms` : "—"}</td>
              <td>
                <span
                  className={
                    e.stats24h.uptimePercent >= 99
                      ? "uptime-good"
                      : e.stats24h.uptimePercent >= 95
                        ? "uptime-warn"
                        : "uptime-bad"
                  }
                >
                  {e.stats24h.checks > 0 ? `${e.stats24h.uptimePercent}%` : "—"}
                </span>
              </td>
              <td className="type-cell">
                {e.current.contentType
                  ? e.current.contentType.split(";")[0].slice(0, 24)
                  : "—"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
