import type { ReactNode } from "react";
import { Link } from "react-router-dom";

const FEATURES = [
  { icon: "◉", text: "Ping UP/DOWN theo từng endpoint" },
  { icon: "▣", text: "Metrics latency, uptime %, p95" },
  { icon: "◈", text: "36 module kiểm tra an ninh" },
];

export function AuthLayout({
  children,
  title,
  subtitle,
}: {
  children: ReactNode;
  title?: string;
  subtitle?: string;
}) {
  return (
    <div className="auth-layout">
      <aside className="auth-brand" aria-hidden={false}>
        <div className="auth-brand-inner">
          <Link to="/" className="auth-logo">
            <span className="auth-logo-mark" aria-hidden>
              ✓
            </span>
            UpCheck
          </Link>
          <h2 className="auth-brand-title">
            Giám sát toàn bộ
            <br />
            <span className="auth-brand-accent">hệ thống của bạn</span>
          </h2>
          <p className="auth-brand-desc">
            Uptime monitoring và mô phỏng bảo mật hợp pháp — một dashboard cho mọi
            domain.
          </p>
          <ul className="auth-features">
            {FEATURES.map((f) => (
              <li key={f.text}>
                <span className="auth-feature-icon">{f.icon}</span>
                {f.text}
              </li>
            ))}
          </ul>
        </div>
        <div className="auth-brand-glow auth-brand-glow-1" />
        <div className="auth-brand-glow auth-brand-glow-2" />
      </aside>

      <main className="auth-panel">
        <div className="auth-panel-inner">
          <div className="auth-card">
            {title && <h1 className="auth-card-title">{title}</h1>}
            {subtitle && <p className="auth-card-subtitle">{subtitle}</p>}
            {children}
          </div>
          <p className="auth-legal">
            © {new Date().getFullYear()} UpCheck ·{" "}
            <Link to="/">Trang chủ</Link>
          </p>
        </div>
      </main>
    </div>
  );
}

export function GoogleIcon() {
  return (
    <svg width="20" height="20" viewBox="0 0 48 48" aria-hidden>
      <path
        fill="#FFC107"
        d="M43.611 20.083H42V20H24v8h11.303C33.654 32.657 29.203 36 24 36c-5.523 0-10-4.477-10-10s4.477-10 10-10c2.837 0 5.402 1.193 7.278 3.111l5.657-5.657C33.64 11.053 29.082 9 24 9 14.523 9 6 17.523 6 27s8.523 18 18 18c9.406 0 17.228-7.224 17.956-16.395z"
      />
      <path
        fill="#FF3D00"
        d="M6 27H2v8h8.611C10.113 32.24 12 29.657 12 27s-1.887-5.24-1.389-8z"
      />
      <path
        fill="#4CAF50"
        d="M24 44c5.166 0 9.86-1.977 13.409-5.192l-6.19-5.238C29.211 35.091 26.715 36 24 36c-5.202 0-9.619-3.317-11.283-7.946l-6.522 5.238C9.505 39.556 16.227 44 24 44z"
      />
      <path
        fill="#1976D2"
        d="M43.611 20.083L42 20H24v8h11.303a18.04 18.04 0 0 1-6.087 5.571l6.19 5.238C36.971 39.205 44 34 44 24c0-1.341-.138-2.65-.389-3.917z"
      />
    </svg>
  );
}
