import { Link } from "react-router-dom";
import { useAuth } from "../context/AuthContext";

const PLANS = [
  {
    id: "basic",
    name: "Basic",
    price: "Miễn phí",
    highlight: false,
    desc: "Cho side project & cá nhân",
    features: [
      "2 sites",
      "5 endpoints / site",
      "Ping mỗi 15 phút",
      "Metrics: latency, status, path",
      "7 ngày lịch sử",
      "10 security scans / tháng",
    ],
    cta: "Bắt đầu miễn phí",
    href: "/login",
  },
  {
    id: "pro",
    name: "Pro",
    price: "$5",
    period: "/tháng",
    highlight: true,
    desc: "Cho startup & production",
    features: [
      "10 sites",
      "25 endpoints / site",
      "Ping mỗi 5 phút",
      "Uptime %, avg, p95 latency",
      "90 ngày lịch sử",
      "Full security scan (36 modules)",
    ],
    cta: "Nâng cấp Pro",
    href: "/login",
  },
  {
    id: "custom",
    name: "Custom",
    price: "Liên hệ",
    highlight: false,
    desc: "Enterprise & on-premise",
    features: [
      "Unlimited sites & endpoints",
      "Interval tùy chỉnh (1 phút+)",
      "Deploy VPC / on-premise",
      "SIEM & webhook integration",
      "SLA & dedicated support",
      "Custom security modules",
    ],
    cta: "Liên hệ sales",
    href: "mailto:sales@upcheck.dev",
    external: true,
  },
];

export function HomePage() {
  const { user } = useAuth();

  return (
    <div className="home">
      <section className="hero">
        <div className="hero-badge">Uptime + Security monitoring</div>
        <h1>
          Giám sát mọi <span className="gradient">endpoint</span>
          <br />
          trên domain của bạn
        </h1>
        <p className="hero-sub">
          Ping UP/DOWN theo từng đường dẫn, metrics latency & uptime, mô phỏng kiểm
          tra an ninh hợp pháp — một dashboard cho toàn bộ hệ thống.
        </p>
        <div className="hero-cta">
          {user ? (
            <Link to="/sites" className="btn-primary btn-lg">
              Vào Dashboard
            </Link>
          ) : (
            <>
              <Link to="/login" className="btn-primary btn-lg">
                Bắt đầu miễn phí
              </Link>
              <a href="#pricing" className="btn-secondary btn-lg">
                Xem bảng giá
              </a>
            </>
          )}
        </div>
        <div className="hero-stats">
          <div>
            <strong>36</strong>
            <span>Security modules</span>
          </div>
          <div>
            <strong>Per-path</strong>
            <span>Endpoint metrics</span>
          </div>
          <div>
            <strong>p95</strong>
            <span>Latency stats</span>
          </div>
        </div>
      </section>

      <section className="features-section">
        <h2>Tính năng chính</h2>
        <div className="features-grid">
          {[
            {
              title: "Multi-endpoint ping",
              desc: "Theo dõi /, /api, /admin — mỗi path có status, ms, HTTP code riêng.",
            },
            {
              title: "Metrics 24h",
              desc: "Uptime %, avg/min/max, p95 latency từng endpoint.",
            },
            {
              title: "Security simulation",
              desc: "Phishing, RCE, SSRF, DDoS, AI prompt injection, API key leak…",
            },
            {
              title: "Bất kỳ domain",
              desc: "HTTP/HTTPS, custom port — vd. http://host:5632",
            },
          ].map((f) => (
            <div key={f.title} className="feature-card">
              <h3>{f.title}</h3>
              <p>{f.desc}</p>
            </div>
          ))}
        </div>
      </section>

      <section id="pricing" className="pricing-section">
        <h2>Bảng giá</h2>
        <p className="section-sub">Chọn gói phù hợp — nâng cấp bất cứ lúc nào</p>
        <div className="pricing-grid">
          {PLANS.map((p) => (
            <div
              key={p.id}
              className={`pricing-card ${p.highlight ? "pricing-featured" : ""}`}
            >
              {p.highlight && <span className="pricing-tag">Phổ biến</span>}
              <h3>{p.name}</h3>
              <p className="pricing-desc">{p.desc}</p>
              <p className="pricing-price">
                {p.price}
                {p.period && <span className="pricing-period">{p.period}</span>}
              </p>
              <ul>
                {p.features.map((f) => (
                  <li key={f}>{f}</li>
                ))}
              </ul>
              {p.external ? (
                <a href={p.href} className={p.highlight ? "btn-primary" : "btn-secondary"}>
                  {p.cta}
                </a>
              ) : (
                <Link
                  to={p.href}
                  className={p.highlight ? "btn-primary" : "btn-secondary"}
                >
                  {p.cta}
                </Link>
              )}
            </div>
          ))}
        </div>
      </section>

      <section className="cta-section">
        <h2>Sẵn sàng giám sát?</h2>
        <p>Thêm domain đầu tiên trong 30 giây — không cần thẻ tín dụng (Basic).</p>
        <Link to="/login" className="btn-primary btn-lg">
          Tạo tài khoản
        </Link>
      </section>
    </div>
  );
}
