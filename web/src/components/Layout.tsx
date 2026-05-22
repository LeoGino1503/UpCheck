import { Link, Outlet, useLocation } from "react-router-dom";
import { useAuth } from "../context/AuthContext";

export function Layout() {
  const { user, logout } = useAuth();
  const loc = useLocation();

  return (
    <div className="app">
      <header className="header">
        <Link to="/" className="logo">
          UpCheck
        </Link>
        <nav className="nav">
          <Link to="/" className={loc.pathname === "/" ? "active" : ""}>
            Home
          </Link>
          {user && (
            <Link to="/sites" className={loc.pathname.startsWith("/sites") ? "active" : ""}>
              Dashboard
            </Link>
          )}
          <a href="/#pricing" className={loc.hash === "#pricing" ? "active" : ""}>
            Giá
          </a>
        </nav>
        <div className="header-right">
          {user ? (
            <>
              <span className="email">{user.email}</span>
              <button type="button" className="btn-ghost" onClick={logout}>
                Đăng xuất
              </button>
            </>
          ) : null}
        </div>
      </header>
      <main className={loc.pathname === "/" ? "main-home" : "main"}>
        <Outlet />
      </main>
    </div>
  );
}
