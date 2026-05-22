import { SEVERITY_LEVELS } from "../lib/severity";

type Counts = {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
};

export function SeverityCounts({ counts }: { counts: Counts }) {
  return (
    <div className="severity-summary">
      <p className="severity-summary-title">Phân loại mức độ phát hiện</p>
      <div className="severity-counts">
        {SEVERITY_LEVELS.map((level) => {
          const n = counts[level.id];
          return (
            <div
              key={level.id}
              className={`severity-chip severity-${level.id}`}
              title={level.desc}
            >
              <span className="severity-chip-label">{level.label}</span>
              <span className="severity-chip-en">{level.labelEn}</span>
              <span className="severity-chip-count">{n}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const meta = SEVERITY_LEVELS.find((s) => s.id === severity);
  if (!meta) return <span className="severity-badge severity-unknown">{severity}</span>;
  return (
    <span
      className={`severity-badge severity-${meta.id}`}
      title={meta.desc}
    >
      {meta.label}
    </span>
  );
}
