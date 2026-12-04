// Lưu JWT quản trị ở localStorage. Bọc try/catch vì một số trình duyệt chặn localStorage.
const TOKEN_KEY = "lad_admin_token";

export function getAdminToken() {
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setAdminToken(token) {
  try {
    localStorage.setItem(TOKEN_KEY, token);
  } catch {
    // không lưu được thì phiên chỉ còn trong tab hiện tại
  }
}

export function clearAdminToken() {
  try {
    localStorage.removeItem(TOKEN_KEY);
  } catch {
    // ignore
  }
}
