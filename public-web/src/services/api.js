import axios from "axios";

// Địa chỉ API công khai (proxy giới hạn API qua Cloudflare Tunnel), đặt bằng VITE_API_BASE_URL lúc build.
// Khi chạy dev mà chưa đặt biến này thì dùng proxy công khai chạy local.
const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || (import.meta.env.DEV ? "http://127.0.0.1:8080" : "");

if (!API_BASE_URL) {
  console.error("Chưa cấu hình VITE_API_BASE_URL cho bản build.");
}

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 35000,
});
