export const SEVERITY_LEVELS = [
  {
    id: "critical" as const,
    short: "C",
    label: "Nghiêm trọng",
    labelEn: "Critical",
    desc: "Lỗ hổng nghiêm trọng — cần xử lý ngay",
  },
  {
    id: "high" as const,
    short: "H",
    label: "Cao",
    labelEn: "High",
    desc: "Rủi ro cao — ưu tiên khắc phục",
  },
  {
    id: "medium" as const,
    short: "M",
    label: "Trung bình",
    labelEn: "Medium",
    desc: "Cần xem xét và lên kế hoạch sửa",
  },
  {
    id: "low" as const,
    short: "L",
    label: "Thấp",
    labelEn: "Low",
    desc: "Ảnh hưởng hạn chế",
  },
  {
    id: "info" as const,
    short: "I",
    label: "Thông tin",
    labelEn: "Info",
    desc: "Ghi nhận / khuyến nghị, không phải lỗ hổng",
  },
] as const;

export type SeverityId = (typeof SEVERITY_LEVELS)[number]["id"];

export function getSeverityMeta(id: string) {
  return SEVERITY_LEVELS.find((s) => s.id === id);
}
