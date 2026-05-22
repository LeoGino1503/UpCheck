import { useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { setApiKey } from "../api/client";
import { AuthLayout } from "../components/AuthLayout";
import { useAuth } from "../context/AuthContext";

export function AuthCallbackPage() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const { refresh } = useAuth();
  const [error, setError] = useState("");

  useEffect(() => {
    const err = params.get("error");
    if (err) {
      const messages: Record<string, string> = {
        google_denied: "Đăng nhập Google bị hủy hoặc không hợp lệ",
        google_failed: "Không xác thực được tài khoản Google",
        google_not_configured: "Google OAuth chưa được cấu hình trên server",
      };
      setError(messages[err] ?? "Đăng nhập thất bại");
      return;
    }

    const token = params.get("token");
    if (!token) {
      setError("Thiếu token đăng nhập");
      return;
    }

    setApiKey(token);
    refresh()
      .then(() => navigate("/sites", { replace: true }))
      .catch(() => setError("Không tải được phiên đăng nhập"));
  }, [params, navigate, refresh]);

  if (error) {
    return (
      <AuthLayout title="Đăng nhập thất bại" subtitle={error}>
        <Link to="/login" className="btn-primary btn-block auth-submit">
          Quay lại đăng nhập
        </Link>
      </AuthLayout>
    );
  }

  return (
    <AuthLayout title="Đang đăng nhập…" subtitle="Xác thực Google, vui lòng đợi">
      <div className="auth-loading">
        <span className="auth-spinner auth-spinner-lg" aria-hidden />
      </div>
    </AuthLayout>
  );
}
