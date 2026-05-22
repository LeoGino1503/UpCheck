import { useMemo } from "react";
import type { LatencySeries } from "../api/types";

const COLORS = ["#14b8a6", "#5eead4", "#fbbf24", "#fb923c", "#a78bfa"];

type Props = {
  series: LatencySeries[];
  hours: number;
  selectedMonitorId?: string | "all";
};

export function LatencyChart({ series, hours, selectedMonitorId = "all" }: Props) {
  const visible = useMemo(() => {
    if (selectedMonitorId === "all") return series.filter((s) => s.points.length > 0);
    return series.filter((s) => s.monitorId === selectedMonitorId);
  }, [series, selectedMonitorId]);

  const { paths, labels, maxMs, width, height, hasData } = useMemo(() => {
    const W = 640;
    const H = 220;
    const pad = { t: 16, r: 16, b: 32, l: 48 };
    const innerW = W - pad.l - pad.r;
    const innerH = H - pad.t - pad.b;

    const allPoints = visible.flatMap((s) => s.points);
    if (allPoints.length === 0) {
      return {
        paths: [] as { d: string; color: string; name: string }[],
        labels: [] as { x: number; text: string }[],
        maxMs: 0,
        width: W,
        height: H,
        hasData: false,
      };
    }

    const times = allPoints.map((p) => new Date(p.at).getTime());
    const minT = Math.min(...times);
    const maxT = Math.max(...times);
    const tRange = maxT - minT || 1;

    const msValues = allPoints
      .map((p) => p.responseMs)
      .filter((x): x is number => x != null);
    const maxVal = Math.max(...msValues, 100);

    const chartPaths = visible.map((s, idx) => {
      const pts = s.points.filter((p) => p.responseMs != null);
      if (pts.length === 0) return null;
      const d = pts
        .map((p, i) => {
          const x = pad.l + ((new Date(p.at).getTime() - minT) / tRange) * innerW;
          const y = pad.t + innerH - (p.responseMs! / maxVal) * innerH;
          return `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
        })
        .join(" ");
      return { d, color: COLORS[idx % COLORS.length], name: s.name };
    }).filter(Boolean) as { d: string; color: string; name: string }[];

    const labelCount = 5;
    const timeLabels = Array.from({ length: labelCount }, (_, i) => {
      const t = minT + (tRange * i) / (labelCount - 1);
      return {
        x: pad.l + (innerW * i) / (labelCount - 1),
        text: new Date(t).toLocaleTimeString("vi-VN", {
          hour: "2-digit",
          minute: "2-digit",
        }),
      };
    });

    return {
      paths: chartPaths,
      labels: timeLabels,
      maxMs: maxVal,
      width: W,
      height: H,
      hasData: true,
      pad,
      innerH,
    };
  }, [visible]);

  if (!hasData) {
    return (
      <div className="latency-chart-empty">
        <p className="muted">
          Chưa có dữ liệu ping trong {hours}h qua. Scheduler sẽ ghi nhận sau lần ping tiếp theo
          (mỗi 15 phút).
        </p>
      </div>
    );
  }

  const pad = { t: 16, r: 16, b: 32, l: 48 };
  const innerH = height - pad.t - pad.b;

  return (
    <div className="latency-chart">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="latency-chart-svg"
        role="img"
        aria-label={`Biểu đồ latency ${hours} giờ`}
      >
        {[0, 0.25, 0.5, 0.75, 1].map((f) => {
          const y = pad.t + innerH * (1 - f);
          const ms = Math.round(maxMs * f);
          return (
            <g key={f}>
              <line
                x1={pad.l}
                x2={width - pad.r}
                y1={y}
                y2={y}
                className="latency-grid"
              />
              <text x={4} y={y + 4} className="latency-axis-label">
                {ms} ms
              </text>
            </g>
          );
        })}
        {paths.map((p) => (
          <path
            key={p.name}
            d={p.d}
            fill="none"
            stroke={p.color}
            strokeWidth={2}
            strokeLinejoin="round"
            strokeLinecap="round"
          />
        ))}
        {labels.map((l, i) => (
          <text
            key={i}
            x={l.x}
            y={height - 8}
            textAnchor="middle"
            className="latency-axis-label"
          >
            {l.text}
          </text>
        ))}
      </svg>
      <div className="latency-legend">
        {paths.map((p) => (
          <span key={p.name} className="latency-legend-item">
            <span className="latency-legend-dot" style={{ background: p.color }} />
            {p.name}
          </span>
        ))}
      </div>
    </div>
  );
}
