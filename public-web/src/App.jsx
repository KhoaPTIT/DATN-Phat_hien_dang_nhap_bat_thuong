import { Navigate, Route, Routes } from "react-router-dom";

import "./App.css";
import LoginPage from "./pages/LoginPage";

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
