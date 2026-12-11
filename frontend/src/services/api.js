import axios from "axios";

import { clearAdminToken, getAdminToken } from "./auth";

// Địa chỉ backend lấy từ VITE_API_BASE_URL (xem .env.example ở thư mục gốc).
const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || "http://localhost:8000";

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
});

// Các route công khai, không gửi kèm JWT quản trị.
const PUBLIC_PATHS = new Set(["/login", "/login/verify-otp", "/login/resend-otp", "/admin/login"]);

// Gắn JWT quản trị (nếu có) vào các request tới API quản trị.
apiClient.interceptors.request.use((config) => {
  const token = getAdminToken();
  if (token && !PUBLIC_PATHS.has(config.url)) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

// Token hết hạn hoặc không hợp lệ: xoá token và về trang đăng nhập quản trị.
// Chỉ xử lý khi request bị 401 có mang token, để lỗi sai mật khẩu ở trang /login không đăng xuất quản trị viên.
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
