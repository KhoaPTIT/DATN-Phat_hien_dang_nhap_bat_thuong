import axios from "axios";

// Bản deploy trên Cloudflare Pages gọi API cùng nguồn qua Pages Functions (/api/*, địa chỉ tunnel lấy từ KV phía Cloudflare).
// VITE_API_BASE_URL (nếu đặt lúc build) được ưu tiên; khi chạy dev mà chưa đặt thì dùng proxy công khai chạy local.
const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || (import.meta.env.DEV ? "http://127.0.0.1:8080" : "/api");

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 35000,
});
