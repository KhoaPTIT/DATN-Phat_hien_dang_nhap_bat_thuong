import L from "leaflet";
import markerIcon2x from "leaflet/dist/images/marker-icon-2x.png";
import markerIcon from "leaflet/dist/images/marker-icon.png";
import markerShadow from "leaflet/dist/images/marker-shadow.png";
import { useEffect, useMemo, useState } from "react";
import { CircleMarker, MapContainer, Marker, Polyline, Popup, TileLayer, useMap } from "react-leaflet";
import { Link } from "react-router-dom";

import { apiClient } from "../services/api";
import { ACTION_COLORS, ACTION_LABELS, actionColor, actionLabel, NO_SCORE_COLOR, travelLine } from "../services/risk";

// Leaflet không tự tìm được ảnh marker khi build bằng Vite, khai báo lại đường dẫn.
delete L.Icon.Default.prototype._getIconUrl;
L.Icon.Default.mergeOptions({
  iconRetinaUrl: markerIcon2x,
  iconUrl: markerIcon,
  shadowUrl: markerShadow,
});

// Căn lại khung nhìn khi `fitKey` đổi (có đường bay mới hoặc số điểm thay đổi),
// không căn lại ở mỗi lần làm mới để không làm giật bản đồ khi đang kéo/zoom.
function FitView({ positions, fitKey }) {
  const map = useMap();

  useEffect(() => {
    if (!positions.length) return;
    if (positions.length === 1) map.setView(positions[0], 6);
    else map.fitBounds(positions, { padding: [30, 30], maxZoom: 6 });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fitKey, map]);

  return null;
}

// Bản đồ: mỗi lần thử có toạ độ là một chấm, màu theo hành động.
// Đường đỏ là lần di chuyển bất khả thi gần nhất, lấy từ bằng chứng của cảnh báo.
export default function MapPanel({ latestAlert, points, windowLabel }) {
  const [line, setLine] = useState(() => travelLine(latestAlert));
  const [seenAlert, setSeenAlert] = useState(latestAlert);
  // Cảnh báo mới có đường bay thì vẽ đường đó (điều chỉnh state ngay khi render thay vì setState trong effect).
  if (latestAlert !== seenAlert) {
    setSeenAlert(latestAlert);
    const latest = travelLine(latestAlert);
    if (latest) setLine(latest);
  }

  useEffect(() => {
    let cancelled = false;
    apiClient
      .get("/alerts", { params: { sort: "recent", page_size: 50 } })
      .then((res) => {
        const recent = res.data.items.map(travelLine).find(Boolean);
        if (!cancelled && recent) setLine((current) => current ?? recent);
      })
      .catch(() => {}); // bản đồ vẫn dùng được khi không tải được lịch sử, chỉ chưa có đường bay cũ
    return () => {
      cancelled = true;
    };
  }, []);

  const located = useMemo(
    () => (points ?? []).filter((p) => p.latitude !== null && p.longitude !== null),
    [points]
  );
  const positions = line ? [line.from, line.to] : located.map((p) => [p.latitude, p.longitude]);
  const fitKey = line ? `line:${line.from}:${line.to}` : `points:${located.length}`;

  return (
    <section className="dashboard-panel map-panel" aria-label="Bản đồ đăng nhập">
      <h2>Bản đồ đăng nhập</h2>
      <div className="dashboard-panel__body map-panel__body">
        <MapContainer center={[16.0, 106.0]} zoom={5} style={{ height: "100%", width: "100%" }}>
          <TileLayer
            attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a>'
            url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png"
          />
          {located.map((p) => (
            <CircleMarker
              key={p.id}
              center={[p.latitude, p.longitude]}
              radius={p.action === "lock" || p.action === "step_up" ? 8 : 6}
              pathOptions={{ color: "#ffffff", weight: 1, fillColor: actionColor(p.action), fillOpacity: 0.85 }}
            >
              <Popup>
                <strong>{p.username}</strong>, {p.success ? "đúng mật khẩu" : "sai mật khẩu"}
                <br />
                {[p.city, p.country].filter(Boolean).join(", ") || "không rõ vị trí"} · {p.ip_address}
                <br />
                {p.score !== null ? `Điểm ${p.score} → ${actionLabel(p.action)}` : "Lịch sử nạp sẵn (không có điểm)"}
                <br />
                {new Date(p.created_at).toLocaleString("vi-VN")}
                {p.user_id && (
                  <>
                    <br />
                    <Link to={`/dashboard/users/${p.user_id}`}>Xem hồ sơ tài khoản</Link>
                  </>
                )}
              </Popup>
            </CircleMarker>
          ))}
          {line && (
            <>
              <Marker position={line.from} />
              <Marker position={line.to} />
              <Polyline positions={[line.from, line.to]} pathOptions={{ color: "red", weight: 3 }} />
            </>
          )}
          <FitView positions={positions} fitKey={fitKey} />
        </MapContainer>

        <div className="map-panel__legend">
          {Object.entries(ACTION_LABELS).map(([action, label]) => (
            <span key={action}>
              <i style={{ background: ACTION_COLORS[action] }} />
              {label}
            </span>
          ))}
          <span>
            <i style={{ background: NO_SCORE_COLOR }} />
            Lịch sử nạp sẵn
          </span>
          {line && (
            <span>
              <i className="map-panel__legend-line" />
              Di chuyển bất khả thi
            </span>
          )}
        </div>

        {points && located.length === 0 && !line && (
          <p className="map-panel__empty">
            Chưa có lần đăng nhập nào xác định được vị trí trong {windowLabel} qua (IP nội bộ không có vị trí).
          </p>
        )}
      </div>
    </section>
  );
}
