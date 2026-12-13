import { apiClient } from "./api";

const SESSION_KEY = "lad_user_session";

// Phiên người dùng chỉ sống trong tab hiện tại, tách biệt với JWT quản trị.
export function loadUserSession() {
  try {
    const data = JSON.parse(sessionStorage.getItem(SESSION_KEY) || "null");
    return data && typeof data.token === "string" && typeof data.username === "string" ? data : null;
  } catch {
    return null;
  }
}

export function saveUserSession(session) {
  try {
    sessionStorage.setItem(SESSION_KEY, JSON.stringify(session));
  } catch {
    // Trình duyệt chặn sessionStorage thì phiên chỉ còn đến khi tải lại trang
  }
}

export function clearUserSession() {
  try {
    sessionStorage.removeItem(SESSION_KEY);
  } catch {
    // Bỏ qua khi trình duyệt chặn sessionStorage
  }
}

export async function fetchSessionUser(token) {
  const response = await apiClient.post("/login/session", { session_token: token });
  return response.data?.success ? response.data.username : null;
}

export async function revokeUserSession(token) {
  await apiClient.post("/logout", { session_token: token });
}
