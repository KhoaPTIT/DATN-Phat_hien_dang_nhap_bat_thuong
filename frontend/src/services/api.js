import axios from "axios";

import { clearAdminToken, getAdminToken } from "./auth";

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || "http://localhost:8000";

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
});

const PUBLIC_PATHS = new Set(["/login", "/login/verify-otp", "/login/resend-otp", "/login/session", "/logout", "/admin/login"]);

apiClient.interceptors.request.use((config) => {
  const token = getAdminToken();
  if (token && !PUBLIC_PATHS.has(config.url)) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

// Chỉ xử lý 401 của request có mang token để lỗi sai mật khẩu ở /login không đăng xuất quản trị viên.
apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401 && error.config?.headers?.Authorization) {
      clearAdminToken();
      window.location.assign("/admin/login");
    }
    return Promise.reject(error);
  },
);
