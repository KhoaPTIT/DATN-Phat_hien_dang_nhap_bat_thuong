import axios from "axios";

// Bản deploy gọi API cùng nguồn qua Pages Functions, VITE_API_BASE_URL đặt lúc build được ưu tiên.
const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || (import.meta.env.DEV ? "http://127.0.0.1:8080" : "/api");

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 35000,
});
