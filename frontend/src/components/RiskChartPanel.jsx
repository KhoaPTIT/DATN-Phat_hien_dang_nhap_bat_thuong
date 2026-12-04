import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { CartesianGrid, Cell, ReferenceArea, ResponsiveContainer, Scatter, ScatterChart, Tooltip, XAxis, YAxis, ZAxis } from "recharts";

import { ACTION_COLORS, ACTION_LABELS, actionLabel } from "../services/risk";

// Biểu đồ điểm rủi ro: mỗi lần thử là một chấm, màu theo hành động, nền là 3 vùng ngưỡng.
const BAND_AREAS = [
  { from: "alert_at", to: "step_up_at", label: "cảnh báo", color: ACTION_COLORS.alert },
  { from: "step_up_at", to: "lock_at", label: "xác thực thêm", color: ACTION_COLORS.step_up },
  { from: "lock_at", to: null, label: "khoá", color: ACTION_COLORS.lock },
];

const DAY_MS = 24 * 60 * 60 * 1000;

function formatTime(ms, spanMs) {
  const d = new Date(ms);
  if (spanMs <= 20 * 60 * 1000) return d.toLocaleTimeString("vi-VN", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const time = d.toLocaleTimeString("vi-VN", { hour: "2-digit", minute: "2-digit" });
  return spanMs <= DAY_MS ? time : `${d.getDate()}/${d.getMonth() + 1} ${time}`;
}

// Các lần thử chỉ nằm trong một đoạn ngắn của khoảng đang chọn (ví dụ vài phút trong 7 ngày) thì phóng to trục thời gian
// vào đoạn đó; nếu không, các chấm dồn vào một mép và chồng lên nhau.
function timeDomain(overview, scored) {
  const since = Date.parse(overview.since);
  const now = Date.parse(overview.now);
  if (scored.length === 0) return { domain: [since, now], zoomed: false };
  const first = scored[0].t;
  const last = scored[scored.length - 1].t;
  if (now - first > (now - since) / 2) return { domain: [since, now], zoomed: false };
  const pad = Math.max((last - first) * 0.08, 30 * 1000);
  return { domain: [Math.max(since, first - pad), Math.min(now, last + pad)], zoomed: true };
}

function PointTooltip({ active, payload }) {
  if (!active || !payload?.length) return null;
  const p = payload[0].payload;
  return (
    <div className="risk-chart__tooltip">
      <strong>{p.username}</strong>, {p.success ? "đúng mật khẩu" : "sai mật khẩu"}
      <br />
      Điểm <strong>{p.score}</strong> → <span style={{ color: ACTION_COLORS[p.action] }}>{actionLabel(p.action)}</span>
      <br />
      {p.ip_address}
      {p.city ? ` · ${p.city}` : ""}
      {p.country ? `, ${p.country}` : ""}
      <br />
      {new Date(p.t).toLocaleString("vi-VN")}
      <div className="risk-chart__tooltip-hint">
        {p.user_id ? "Bấm vào chấm để xem hồ sơ tài khoản" : "Tên đăng nhập không tồn tại, không có hồ sơ"}
      </div>
    </div>
  );
}

export default function RiskChartPanel({ overview, error, windowLabel }) {
  const navigate = useNavigate();
  const [hideAllowed, setHideAllowed] = useState(false);
  const scored = overview
    ? overview.points.filter((p) => p.score !== null && p.action !== null).map((p) => ({ ...p, t: Date.parse(p.created_at) }))
    : [];
  const shown = hideAllowed ? scored.filter((p) => p.action !== "allow") : scored;
  // Dùng một Scatter và tô màu từng chấm: chia nhiều Scatter thì tooltip của Recharts hiện nhầm chấm.
  const counts = Object.keys(ACTION_LABELS).map((action) => ({ action, n: scored.filter((p) => p.action === action).length }));
  const bands = overview?.action_bands;
  const { domain, zoomed } = overview ? timeDomain(overview, scored) : { domain: [0, 1], zoomed: false };
  const span = domain[1] - domain[0];
  // Chia trục thời gian thành 6 khoảng đều nhau.
  const ticks = Array.from({ length: 7 }, (_, i) => domain[0] + ((domain[1] - domain[0]) * i) / 6);

  return (
    <section className="dashboard-panel risk-chart" aria-label="Biểu đồ điểm rủi ro">
      <h2>Điểm rủi ro từng lần thử</h2>
      <div className="dashboard-panel__body">
        {error && !overview && <p className="dashboard-panel__placeholder">{error}</p>}
        {!error && !overview && (
          <p className="dashboard-panel__placeholder">
            <span className="spinner" />
            Đang tải...
          </p>
        )}
        {overview && (
          <div className="risk-chart__wrap">
            <div className="risk-chart__legend">
              {counts.map(({ action, n }) => (
                <span key={action}>
                  <i style={{ background: ACTION_COLORS[action] }} />
                  {ACTION_LABELS[action]} ({n})
                </span>
              ))}
              <label className="risk-chart__toggle">
                <input type="checkbox" checked={hideAllowed} onChange={(e) => setHideAllowed(e.target.checked)} />
                Ẩn lần cho qua
              </label>
              {zoomed && (
                <span className="risk-chart__zoom">
                  Đoạn có dữ liệu: {formatTime(domain[0], span)} – {formatTime(domain[1], span)}
                </span>
              )}
            </div>
            <div className="risk-chart__plot">
              <ResponsiveContainer width="100%" height="100%">
                <ScatterChart margin={{ top: 8, right: 16, bottom: 4, left: -16 }}>
                  <CartesianGrid strokeDasharray="3 3" />
                  {bands &&
                    BAND_AREAS.map(({ from, to, label, color }) => (
                      <ReferenceArea
                        key={from}
                        y1={bands[from]}
                        y2={to ? bands[to] : 100}
                        fill={color}
                        fillOpacity={0.08}
                        stroke="none"
                        label={{ value: `${label} ≥ ${bands[from]}`, position: "insideTopLeft", fontSize: 10, fill: color }}
                      />
                    ))}
                  <XAxis
                    type="number"
                    dataKey="t"
                    domain={domain}
                    scale="time"
                    ticks={ticks}
                    interval={0}
                    tickFormatter={(ms) => formatTime(ms, span)}
                    tick={{ fontSize: 10 }}
                  />
                  <YAxis type="number" dataKey="score" domain={[0, 100]} ticks={[0, 25, 50, 75, 100]} tick={{ fontSize: 10 }} />
                  <ZAxis range={[46, 46]} />
                  <Tooltip content={<PointTooltip />} cursor={{ strokeDasharray: "3 3" }} isAnimationActive={false} />
                  <Scatter
                    data={shown}
                    fillOpacity={0.85}
                    stroke="#ffffff"
                    strokeWidth={1}
                    isAnimationActive={false}
                    onClick={(entry) => {
                      const userId = (entry?.payload ?? entry)?.user_id;
                      if (userId) navigate(`/dashboard/users/${userId}`);
                    }}
                  >
                    {shown.map((p) => (
                      <Cell key={p.id} fill={ACTION_COLORS[p.action]} className={p.user_id ? "risk-chart__dot--link" : undefined} />
                    ))}
                  </Scatter>
                </ScatterChart>
              </ResponsiveContainer>
              {scored.length === 0 && (
                <p className="risk-chart__empty">
                  Chưa có lần thử nào trong {windowLabel} qua.
                </p>
              )}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
