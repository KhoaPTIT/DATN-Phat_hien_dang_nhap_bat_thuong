// Tiện ích thuần (không phụ thuộc React) cho bản đồ giám sát đăng nhập: nhãn mức rủi ro, gom nhóm điểm theo lưới điểm ảnh,
// định dạng chuỗi hiển thị. Mức rủi ro do backend tính theo ngưỡng hành động đang dùng (`action_bands`).

export const RISK_LEVELS = {
  normal: { label: "Bình thường", color: "#16a34a", rank: 1 },
  suspicious: { label: "Đáng ngờ", color: "#f59e0b", rank: 2 },
  danger: { label: "Nguy hiểm", color: "#dc2626", rank: 3 },
};
export const UNKNOWN_LEVEL = { label: "Chưa có điểm", color: "#94a3b8", rank: 0 };

export function levelInfo(level) {
  return RISK_LEVELS[level] ?? UNKNOWN_LEVEL;
}

// Khoảng điểm của từng mức theo ngưỡng thật của hệ thống (vd 0–39 / 40–64 / 65–100).
export function levelRanges(bands) {
  if (!bands) return {};
  return {
    normal: `0–${bands.alert_at - 1}`,
    suspicious: `${bands.alert_at}–${bands.step_up_at - 1}`,
    danger: `${bands.step_up_at}–100`,
  };
}

// Hành động của hệ thống ứng với Allow / Challenge / Block.
const ACTION_RESPONSE = {
  allow: "Allow — cho qua",
  alert: "Allow — cho qua, ghi cảnh báo",
  step_up: "Challenge — yêu cầu OTP",
  lock: "Block — khoá tạm",
};

export function actionResponse(action) {
  return ACTION_RESPONSE[action] ?? null;
}

let regionNames = null;
try {
  regionNames = new Intl.DisplayNames(["vi"], { type: "region" });
} catch {
  regionNames = null;
}

export function countryName(code) {
  if (!code) return null;
  try {
    const name = regionNames?.of(code);
    return name && name !== code ? `${name} (${code})` : code;
  } catch {
    return code;
  }
}

export function formatTime(value) {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date.toLocaleString("vi-VN");
}

export function formatDuration(minutes) {
  if (minutes === null || minutes === undefined) return null;
  if (minutes < 1) return `${Math.round(minutes * 60)} giây`;
  if (minutes < 120) return `${minutes.toLocaleString("vi-VN", { maximumFractionDigits: 1 })} phút`;
  return `${(minutes / 60).toLocaleString("vi-VN", { maximumFractionDigits: 1 })} giờ`;
}

export function formatNumber(value, digits = 0) {
  if (value === null || value === undefined) return null;
  return value.toLocaleString("vi-VN", { maximumFractionDigits: digits });
}

export function placeLabel(item) {
  const parts = [item.city, countryName(item.country)].filter(Boolean);
  return parts.length ? parts.join(", ") : null;
}

// Mức nặng nhất trong một nhóm điểm.
export function worstLevel(points) {
  let worst = null;
  for (const p of points) {
    if (levelInfo(p.risk_level).rank > levelInfo(worst).rank) worst = p.risk_level;
  }
  return worst;
}

// Gom các điểm rơi vào cùng một ô `cellSize` px ở mức zoom hiện tại. `project` là map.project của Leaflet. Trả về danh
// sách nhóm có khoá ổn định theo ô, vị trí trung bình, số vị trí khác nhau và mức nặng nhất.
export function clusterPoints(points, project, zoom, cellSize = 44) {
  const cells = new Map();
  for (const point of points) {
    const { x, y } = project([point.latitude, point.longitude], zoom);
    const key = `${zoom}:${Math.floor(x / cellSize)}:${Math.floor(y / cellSize)}`;
    let cell = cells.get(key);
    if (!cell) {
      cell = { key, points: [], locations: new Set(), lat: 0, lon: 0 };
      cells.set(key, cell);
    }
    cell.points.push(point);
    cell.locations.add(`${point.latitude.toFixed(4)},${point.longitude.toFixed(4)}`);
    cell.lat += point.latitude;
    cell.lon += point.longitude;
  }
  return [...cells.values()].map((cell) => {
    const n = cell.points.length;
    const sorted = [...cell.points].sort(
      (a, b) => levelInfo(b.risk_level).rank - levelInfo(a.risk_level).rank || new Date(b.created_at) - new Date(a.created_at),
    );
    return {
      key: cell.key,
      position: [cell.lat / n, cell.lon / n],
      points: sorted,
      distinctLocations: cell.locations.size,
      level: worstLevel(cell.points),
    };
  });
}
