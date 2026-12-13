
export const ACTION_LABELS = {
  allow: "Cho qua",
  alert: "Cảnh báo",
  step_up: "Xác thực thêm",
  lock: "Khoá",
};

export const ACTION_COLORS = {
  allow: "#16a34a",
  alert: "#ca8a04",
  step_up: "#ea580c",
  lock: "#dc2626",
};
export const NO_SCORE_COLOR = "#94a3b8";

export function actionColor(action) {
  return ACTION_COLORS[action] ?? NO_SCORE_COLOR;
}

// Phải trùng với tên backend ghi vào alerts.attack_family.
export const ML_FAMILIES = [
  "nghi chiếm tài khoản",
  "IP có hành vi tấn công hàng loạt",
  "đăng nhập bất thường",
  "đăng nhập bất thường về vị trí/thời gian",
  "đăng nhập bất thường (mô hình học máy)",
];

export function familyLabel(family) {
  return family ? family.charAt(0).toUpperCase() + family.slice(1) : family;
}

export function actionLabel(action) {
  return ACTION_LABELS[action] ?? "-";
}

export function actionLevel(action) {
  if (action === "step_up" || action === "lock") return "high";
  if (action === "alert") return "medium";
  if (action === "allow") return "low";
  return null;
}

export function incidentAction(alert) {
  return alert?.explanation?.action ?? null;
}

export function alertTitle(alert) {
  return familyLabel(alert?.attack_family ?? alert?.explanation?.legacy_alert_type) ?? "Cảnh báo";
}

export function travelLine(alert) {
  const travel = alert?.explanation?.evidence?.impossible_travel;
  if (!travel) return null;
  const { previous_latitude, previous_longitude, latitude, longitude } = travel;
  if ([previous_latitude, previous_longitude, latitude, longitude].some((v) => v === null || v === undefined)) return null;
  return { from: [previous_latitude, previous_longitude], to: [latitude, longitude] };
}

const GROUP_LABELS = { ml: "mô hình", rule: "luật", reputation: "danh tiếng" };

export function evidenceGroupLabel(group) {
  return GROUP_LABELS[group] ?? group;
}

// Lần đúng mật khẩu nhưng bị khoá hoặc chưa qua OTP có authenticated bằng false, không được hiện là thành công.
export function attemptResult(event) {
  if (!event.success) return { label: "Thất bại", className: "result-fail" };
  if (event.authenticated === false) return { label: "Đúng mật khẩu, chưa vào", className: undefined };
  return { label: "Thành công", className: "result-ok" };
}
