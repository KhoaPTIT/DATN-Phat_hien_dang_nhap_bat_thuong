import { Navigate, NavLink, Route, Routes, useLocation, useNavigate } from "react-router-dom";

import "./App.css";
import AdminLoginPage from "./pages/AdminLoginPage";
import CampaignDetailPage from "./pages/CampaignDetailPage";
import CampaignsPage from "./pages/CampaignsPage";
import DashboardPage from "./pages/DashboardPage";
import LoginPage from "./pages/LoginPage";
import RulesPage from "./pages/RulesPage";
import UserProfilePage from "./pages/UserProfilePage";
import { clearAdminToken, getAdminToken } from "./services/auth";

// Chưa có token thì chuyển về trang đăng nhập quản trị. Chữ ký JWT do backend kiểm tra.
function RequireAdmin({ children }) {
  const token = getAdminToken();
  if (!token) {
    return <Navigate to="/admin/login" replace />;
  }
  return children;
}

function navLinkClass({ isActive }) {
  return isActive ? "active" : undefined;
}

// Header của web app mẫu (trang khách hàng), tách riêng khỏi menu quản trị.
function SiteHeader() {
  return (
    <header className="site-header">
      <span className="site-header__brand">Anomaly Login Detection</span>
    </header>
  );
}

function LogoutButton() {
  const navigate = useNavigate();
  if (!getAdminToken()) return null;
  return (
    <button
      type="button"
      className="app-nav__logout"
      onClick={() => {
        clearAdminToken();
        navigate("/admin/login", { replace: true });
      }}
    >
      Đăng xuất
    </button>
  );
}

function AdminNav() {
  return (
    <nav className="app-nav">
      <span className="app-nav__brand">Anomaly Login Detection</span>
      {/* Đã đăng nhập thì không cần mục này; route /admin/login giữ nguyên. */}
      {!getAdminToken() && (
        <NavLink to="/admin/login" className={navLinkClass}>
          Đăng nhập quản trị
        </NavLink>
      )}
      <NavLink to="/dashboard" end className={navLinkClass}>
        Dashboard
      </NavLink>
      <NavLink to="/dashboard/campaigns" className={navLinkClass}>
        Chiến dịch
      </NavLink>
      <NavLink to="/dashboard/rules" className={navLinkClass}>
        Luật
      </NavLink>
      <LogoutButton />
    </nav>
  );
}

export default function App() {
  const { pathname } = useLocation();
  const isSiteRoute = pathname === "/login";

  return (
    <div>
      {isSiteRoute ? <SiteHeader /> : <AdminNav />}
      <div className="app-main">
        <Routes>
          <Route path="/" element={<Navigate to="/login" replace />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/admin/login" element={<AdminLoginPage />} />
          <Route
            path="/dashboard"
            element={
              <RequireAdmin>
                <DashboardPage />
              </RequireAdmin>
            }
          />
          <Route
            path="/dashboard/campaigns"
            element={
              <RequireAdmin>
                <CampaignsPage />
              </RequireAdmin>
            }
          />
          <Route
            path="/dashboard/campaigns/:campaignId"
            element={
              <RequireAdmin>
                <CampaignDetailPage />
              </RequireAdmin>
            }
          />
          <Route
            path="/dashboard/rules"
            element={
              <RequireAdmin>
                <RulesPage />
              </RequireAdmin>
            }
          />
          <Route
            path="/dashboard/users/:userId"
            element={
              <RequireAdmin>
                <UserProfilePage />
              </RequireAdmin>
            }
          />
        </Routes>
      </div>
    </div>
  );
}
