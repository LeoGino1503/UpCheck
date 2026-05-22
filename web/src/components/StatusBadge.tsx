type Status = "up" | "down" | "unknown" | "degraded" | string | null | undefined;

export function StatusBadge({ status }: { status: Status }) {
  const s = (status ?? "unknown").toLowerCase();
  const map: Record<string, string> = {
    up: "badge-up",
    down: "badge-down",
    degraded: "badge-warn",
    unknown: "badge-muted",
  };
  const label =
    s === "up" ? "UP" : s === "down" ? "DOWN" : s === "degraded" ? "DEGRADED" : "—";

  return <span className={`badge ${map[s] ?? "badge-muted"}`}>{label}</span>;
}
