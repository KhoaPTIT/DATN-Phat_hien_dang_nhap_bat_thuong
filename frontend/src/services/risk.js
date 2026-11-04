// Mỗi lần thử có một điểm rủi ro và một hành động; mỗi sự cố có một cảnh báo. Tiện ích dùng chung để các khu vực của
// dashboard đọc dữ liệu theo cùng một cách.

export const ACTION_LABELS = {
  allow: "Cho qua",
  alert: "Cảnh báo",
  step_up: "Xác thực thêm",
  lock: "Khoá",
};

export function actionLabel(action) {
  return ACTION_LABELS[action] ?? "-";
}

// Mức màu theo hành động: allow -> thấp, alert -> trung bình, step_up/lock -> cao.
export function actionLevel(action) {
  if (action === "step_up" || action === "lock") return "high";
  if (action === "alert") return "medium";
  if (action === "allow") return "low";
  return null;
}

// Hành động nặng nhất của sự cố; cảnh báo cũ có thể không có thông tin này.
export function incidentAction(alert) {
  return alert?.explanation?.action ?? null;
}

// Tiêu đề ngắn của cảnh báo: họ tấn công gợi ý; cảnh báo cũ dùng loại gốc đã lưu (`legacy_alert_type`).
export function alertTitle(alert) {
  return alert?.attack_family ?? alert?.explanation?.legacy_alert_type ?? "Cảnh báo";
}

const GROUP_LABELS = { ml: "mô hình", rule: "luật", reputation: "danh tiếng" };

export function evidenceGroupLabel(group) {
  return GROUP_LABELS[group] ?? group;
}
