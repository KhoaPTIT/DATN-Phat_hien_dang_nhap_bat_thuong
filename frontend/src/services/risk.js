// Hàm dùng chung cho dashboard: nhãn và màu của hành động, tiêu đề cảnh báo, đường bay trên bản đồ.

export const ACTION_LABELS = {
  allow: "Cho qua",
  alert: "Cảnh báo",
  step_up: "Xác thực thêm",
  lock: "Khoá",
};

// Màu của từng hành động (thẻ số, biểu đồ, bản đồ).
export const ACTION_COLORS = {
  allow: "#16a34a",
  alert: "#ca8a04",
  step_up: "#ea580c",
  lock: "#dc2626",
};
export const NO_SCORE_COLOR = "#94a3b8"; // lần thử không có điểm

export function actionColor(action) {
  return ACTION_COLORS[action] ?? NO_SCORE_COLOR;
}

// Loại tấn công gợi ý khi cảnh báo chỉ do mô hình học máy (không có luật nào khớp). Phải trùng với tên backend ghi vào
// alerts.attack_family: ml/rba/explain.py (COMPONENT_LABELS) và app/detection/alert_intelligence.py.
export const ML_FAMILIES = [
  "nghi chiếm tài khoản",
  "IP có hành vi tấn công hàng loạt",
  "đăng nhập bất thường",
  "đăng nhập bất thường về vị trí/thời gian",
  "đăng nhập bất thường (mô hình học máy)",
];

// Tên loại tấn công để hiển thị: viết hoa chữ đầu cho thống nhất (giá trị lọc gửi API giữ nguyên).
export function familyLabel(family) {
  return family ? family.charAt(0).toUpperCase() + family.slice(1) : family;
}

export function actionLabel(action) {
  return ACTION_LABELS[action] ?? "-";
}

// Mức màu của dòng log: allow -> thấp, alert -> trung bình, step_up/lock -> cao.
export function actionLevel(action) {
  if (action === "step_up" || action === "lock") return "high";
  if (action === "alert") return "medium";
  if (action === "allow") return "low";
  return null;
}

// Hành động nặng nhất của sự cố (cảnh báo cũ có thể không có).
export function incidentAction(alert) {
  return alert?.explanation?.action ?? null;
}

// Tiêu đề ngắn của cảnh báo: họ tấn công gợi ý, nếu không có thì dùng loại cảnh báo cũ.
export function alertTitle(alert) {
  return familyLabel(alert?.attack_family ?? alert?.explanation?.legacy_alert_type) ?? "Cảnh báo";
}

// Hai đầu đường bay của luật di chuyển bất khả thi, lấy từ bằng chứng của cảnh báo.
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

// Kết quả của một lần thử cho cột "Kết quả": `success` chỉ là "mật khẩu đúng"; lần đúng mật khẩu nhưng bị khoá hoặc chưa nhập đúng
// OTP có `authenticated === false` (backend), không được hiện là "Thành công".
export function attemptResult(event) {
  if (!event.success) return { label: "Thất bại", className: "result-fail" };
  if (event.authenticated === false) return { label: "Đúng mật khẩu, chưa vào", className: undefined };
  return { label: "Thành công", className: "result-ok" };
}
