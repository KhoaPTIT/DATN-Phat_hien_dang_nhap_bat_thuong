import { Navigate, Route, Routes } from "react-router-dom";

import "./App.css";
import LoginPage from "./pages/LoginPage";

// Bản công khai chỉ có trang đăng nhập của người dùng; mọi đường dẫn khác quay về /login.
export default function App() {
  return (
    <div>
      <header className="site-header">
        <span className="site-header__brand">Anomaly Login Detection</span>
      </header>
      <div className="app-main">
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="*" element={<Navigate to="/login" replace />} />
        </Routes>
      </div>
    </div>
  );
}
