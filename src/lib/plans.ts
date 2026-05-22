export const PLANS = {
  basic: {
    id: "basic" as const,
    dbPlan: "free" as const,
    name: "Basic",
    price: 0,
    priceLabel: "Miễn phí",
    maxSites: 2,
    maxMonitorsPerSite: 5,
    minIntervalMinutes: 15,
    securityScansPerMonth: 10,
    historyDays: 7,
    features: [
      "UP/DOWN ping mỗi 15 phút",
      "5 endpoints / site",
      "Metrics: latency, status code",
      "7 ngày lịch sử",
      "10 security scan / tháng",
    ],
  },
  pro: {
    id: "pro" as const,
    dbPlan: "pro" as const,
    name: "Pro",
    price: 5,
    priceLabel: "$5/tháng",
    maxSites: 10,
    maxMonitorsPerSite: 25,
    minIntervalMinutes: 5,
    securityScansPerMonth: 100,
    historyDays: 90,
    features: [
      "Ping mỗi 5 phút",
      "25 endpoints / site",
      "Metrics đầy đủ + uptime %, p95",
      "90 ngày lịch sử",
      "Full security scan modules",
      "Email alerts (sắp ra)",
    ],
  },
  custom: {
    id: "custom" as const,
    dbPlan: null,
    name: "Custom",
    price: null,
    priceLabel: "Liên hệ",
    maxSites: -1,
    maxMonitorsPerSite: -1,
    minIntervalMinutes: 1,
    securityScansPerMonth: -1,
    historyDays: 365,
    features: [
      "Unlimited sites & endpoints",
      "Ping interval tùy chỉnh",
      "On-premise / VPC deploy",
      "SIEM webhook integration",
      "Dedicated support & SLA",
      "Custom security modules",
    ],
  },
} as const;

export type PlanId = keyof typeof PLANS;

export function getPlanLimits(dbPlan: "free" | "pro") {
  return dbPlan === "pro" ? PLANS.pro : PLANS.basic;
}

export function getPublicPlans() {
  return [PLANS.basic, PLANS.pro, PLANS.custom];
}
