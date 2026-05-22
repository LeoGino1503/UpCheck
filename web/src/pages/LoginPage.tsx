import { useEffect, useState } from "react";
import { Navigate, useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import { AuthLayout, GoogleIcon } from "../components/AuthLayout";
import { useAuth } from "../context/AuthContext";

type Mode = "login" | "signup";

export function LoginPage() {
  const { user, loading, loginWithPassword, signup } = useAuth();
  const [searchParams] = useSearchParams();
  const [mode, setMode] = useState<Mode>("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [googleEnabled, setGoogleEnabled] = useState(false);

  useEffect(() => {
    const err = searchParams.get("error");
    if (err) {
      const messages: Record<string, string> = {
        google_denied: "Đăng nhập Google bị hủy",
        google_failed: "Xác thực Google thất bại",
        google_not_configured: "Chưa cấu hình Google OAuth trên server",
      };
      setError(messages[err] ?? "Lỗi đăng nhập");
    }
  }, [searchParams]);

  useEffect(() => {
    api.googleConfig().then((c) => setGoogleEnabled(c.enabled)).catch(() => {});
  }, []);

  if (!loading && user) return <Navigate to="/sites" replace />;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      if (mode === "login") {
        await loginWithPassword(email, password);
      } else {
        await signup(email, password);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Thất bại");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <AuthLayout
      title={mode === "login" ? "Chào mừng trở lại" : "Tạo tài khoản"}
      subtitle={
        mode === "login"
          ? "Đăng nhập để quản lý sites và giám sát uptime"
          : "Miễn phí — bắt đầu giám sát trong vài phút"
      }
    >
      {googleEnabled && (
        <>
          <a href="/api/v1/auth/google" className="btn-google">
            <GoogleIcon />
            Tiếp tục với Google
          </a>
          <div className="auth-divider">
            <span>hoặc dùng email</span>
          </div>
        </>
      )}

      <div className="auth-tabs" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={mode === "login"}
          className={`auth-tab ${mode === "login" ? "active" : ""}`}
          onClick={() => {
            setMode("login");
            setError("");
          }}
        >
          Đăng nhập
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mode === "signup"}
          className={`auth-tab ${mode === "signup" ? "active" : ""}`}
          onClick={() => {
            setMode("signup");
            setError("");
          }}
        >
          Đăng ký
        </button>
      </div>

      <form className="auth-form" onSubmit={handleSubmit}>
        <div className="auth-field">
          <label htmlFor="auth-email">Email</label>
          <div className="auth-input-wrap">
            <span className="auth-input-icon" aria-hidden>
              @
            </span>
            <input
              id="auth-email"
              type="email"
              required
              autoComplete="email"
              placeholder="you@company.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>
        </div>

        <div className="auth-field">
          <label htmlFor="auth-password">Mật khẩu</label>
          <div className="auth-input-wrap">
            <span className="auth-input-icon" aria-hidden>
              ◆
            </span>
            <input
              id="auth-password"
              type="password"
              required
              minLength={8}
              autoComplete={mode === "login" ? "current-password" : "new-password"}
              placeholder={mode === "signup" ? "Tối thiểu 8 ký tự" : "••••••••"}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>
        </div>

        {error && (
          <div className="auth-alert" role="alert">
            {error}
          </div>
        )}

        <button
          type="submit"
          className="btn-primary btn-block auth-submit"
          disabled={submitting}
        >
          {submitting ? (
            <>
              <span className="auth-spinner" aria-hidden />
              Đang xử lý…
            </>
          ) : mode === "login" ? (
            "Đăng nhập"
          ) : (
            "Tạo tài khoản"
          )}
        </button>
      </form>

      {!googleEnabled && (
        <p className="auth-hint muted">
          Cấu hình <code>GOOGLE_CLIENT_ID</code> trong <code>.env</code> để bật đăng nhập
          Google.
        </p>
      )}
    </AuthLayout>
  );
}
