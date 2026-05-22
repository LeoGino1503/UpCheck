import { scheduledPingAll } from "../services/site-service.js";

const DEFAULT_INTERVAL_MS = 15 * 60 * 1000;

let lastRun: Date | null = null;
let lastResult: { checked: number; sites: number } | null = null;
let nextRunAt: Date | null = null;
let running = false;
let timer: ReturnType<typeof setInterval> | null = null;

export function getSchedulerStatus() {
  const intervalMinutes = Number(process.env.PING_INTERVAL_MINUTES ?? 15);
  return {
    enabled: timer != null,
    intervalMinutes,
    lastRun: lastRun?.toISOString() ?? null,
    nextRun: nextRunAt?.toISOString() ?? null,
    lastChecked: lastResult?.checked ?? 0,
    lastSites: lastResult?.sites ?? 0,
    running,
  };
}

async function tick() {
  if (running) return;
  running = true;
  try {
    lastResult = await scheduledPingAll();
    lastRun = new Date();
    console.log(
      `[ping-scheduler] Đã ping ${lastResult.checked} monitors · ${lastResult.sites} sites`
    );
  } catch (e) {
    console.error("[ping-scheduler]", e);
  } finally {
    running = false;
  }
}

export function startPingScheduler() {
  if (timer) return;

  const minutes = Number(process.env.PING_INTERVAL_MINUTES ?? 15);
  const intervalMs = Math.max(1, minutes) * 60 * 1000;

  const scheduleNext = () => {
    nextRunAt = new Date(Date.now() + intervalMs);
  };

  scheduleNext();
  // Chạy lần đầu sau 15s (đợi DB/Redis)
  setTimeout(() => {
    tick().then(scheduleNext);
  }, 15_000);

  timer = setInterval(() => {
    tick().then(scheduleNext);
  }, intervalMs);

  console.log(`[ping-scheduler] Bật — ping toàn bộ domain mỗi ${minutes} phút`);
}

export function stopPingScheduler() {
  if (timer) clearInterval(timer);
  timer = null;
}
