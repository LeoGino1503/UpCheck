import type { PingScheduler } from "../api/types";

export function PingSchedulerBadge({ scheduler }: { scheduler: PingScheduler | null }) {
  if (!scheduler) return null;

  const last = scheduler.lastRun
    ? new Date(scheduler.lastRun).toLocaleString("vi-VN")
    : "chưa chạy";
  const next = scheduler.nextRun
    ? new Date(scheduler.nextRun).toLocaleString("vi-VN", {
        hour: "2-digit",
        minute: "2-digit",
      })
    : "—";

  return (
    <div className="scheduler-badge" title="Ping tự động toàn bộ domain trong DB">
      <span className={`scheduler-dot ${scheduler.running ? "active" : ""}`} />
      <span>
        Tự động ping mỗi <strong>{scheduler.intervalMinutes} phút</strong>
        {scheduler.lastChecked > 0 && (
          <> · {scheduler.lastChecked} endpoints</>
        )}
      </span>
      <span className="scheduler-meta">
        Lần cuối: {last} · Tiếp: {next}
      </span>
    </div>
  );
}
