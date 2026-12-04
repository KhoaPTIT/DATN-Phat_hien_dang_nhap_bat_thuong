import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";

import UserRiskChart from "../components/UserRiskChart";
import { apiClient } from "../services/api";
import { actionLabel, alertTitle, attemptResult, incidentAction } from "../services/risk";
import "./UserProfilePage.css";

// Hồ sơ rủi ro của một tài khoản (GET /users/{id}/profile): ngưỡng riêng, thiết bị và quốc gia quen,
// cảnh báo và lịch sử đăng nhập gần đây.
export default function UserProfilePage() {
  const { userId } = useParams();
  // Kết quả gắn với tài khoản đã tải; chuyển sang tài khoản khác thì kết quả cũ không còn khớp nên tự hiện "Đang tải...".
  const [loaded, setLoaded] = useState({ userId: null, profile: null, error: null });
  const current = loaded.userId === userId ? loaded : { profile: null, error: null };
  const { profile, error } = current;

  useEffect(() => {
    // Bỏ kết quả của tài khoản cũ khi đã chuyển sang tài khoản khác (phản hồi đến trễ không được ghi đè hồ sơ đang xem).
    let cancelled = false;
    apiClient
      .get(`/users/${userId}/profile`)
      .then((res) => {
        if (!cancelled) setLoaded({ userId, profile: res.data, error: null });
      })
      .catch((err) => {
        if (!cancelled) {
          setLoaded({
            userId,
            profile: null,
            error: err.response?.status === 404 ? "Không thấy tài khoản." : "Không tải được hồ sơ (cần đăng nhập quản trị).",
          });
        }
      });
    return () => {
      cancelled = true;
    };
  }, [userId]);

  if (error) return <main className="user-profile-page"><p className="user-profile-page__placeholder">{error}</p></main>;
  if (profile === null) {
    return (
      <main className="user-profile-page">
        <p className="user-profile-page__placeholder">
          <span className="spinner" />
          Đang tải...
        </p>
      </main>
    );
  }

  return (
    <main className="user-profile-page">
      <h1>{profile.username}</h1>
      <p className="user-profile-page__hint">
        Tài khoản từ {new Date(profile.created_at).toLocaleDateString("vi-VN")}, mức độ quan trọng {profile.importance}
      </p>

      <section className="user-profile-panel">
        <h2>Ngưỡng rủi ro</h2>
        {profile.risk_profile ? (
          <p>
            Nới lỏng <strong>+{profile.risk_profile.threshold_delta}</strong> điểm so với ngưỡng nhóm, từ {profile.risk_profile.feedback_count} phản hồi
            (trong đó {profile.risk_profile.false_positive_count} báo nhầm).
          </p>
        ) : (
          <p className="user-profile-page__muted">Chưa đủ phản hồi, đang dùng ngưỡng chung của hệ thống.</p>
        )}
      </section>

      <section className="user-profile-panel">
        <h2>Điểm rủi ro các lần đăng nhập</h2>
        <UserRiskChart timeline={profile.timeline} bands={profile.action_bands} personal={Boolean(profile.risk_profile?.threshold_delta)} />
      </section>

      <div className="user-profile-grid">
        <section className="user-profile-panel">
          <h2>Thiết bị quen ({profile.known_devices.length})</h2>
          {profile.known_devices.length === 0 ? (
            <p className="user-profile-page__muted">Chưa có thiết bị nào được ghi nhận.</p>
          ) : (
            <ul className="user-profile-list">
              {profile.known_devices.map((d) => (
                <li key={d.device_fingerprint}>
                  <span className="user-profile-list__title" title={d.user_agent ?? undefined}>
                    {d.label ?? d.user_agent ?? d.device_fingerprint}
                  </span>
                  <span className="user-profile-list__meta">
                    Thấy lần đầu {new Date(d.first_seen_at).toLocaleDateString("vi-VN")}, gần nhất {new Date(d.last_seen_at).toLocaleDateString("vi-VN")}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="user-profile-panel">
          <h2>Quốc gia quen ({profile.known_locations.length})</h2>
          {profile.known_locations.length === 0 ? (
            <p className="user-profile-page__muted">Chưa có vị trí nào được ghi nhận.</p>
          ) : (
            <ul className="user-profile-list">
              {profile.known_locations.map((l) => (
                <li key={`${l.country}-${l.city}`}>
                  <span className="user-profile-list__title">{l.city ? `${l.city}, ${l.country}` : l.country ?? "Không rõ"}</span>
                  <span className="user-profile-list__meta">
                    Thấy lần đầu {new Date(l.first_seen_at).toLocaleDateString("vi-VN")}, gần nhất {new Date(l.last_seen_at).toLocaleDateString("vi-VN")}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <section className="user-profile-panel">
        <h2>Cảnh báo gần đây ({profile.alerts.length})</h2>
        {profile.alerts.length === 0 ? (
          <p className="user-profile-page__muted">Chưa có cảnh báo nào.</p>
        ) : (
          <ul className="user-profile-list">
            {profile.alerts.map((a) => (
              <li key={a.id} className={`user-profile-list--severity-${a.severity}`}>
                <span className="user-profile-list__title">
                  {alertTitle(a)} ({incidentAction(a) ? actionLabel(incidentAction(a)) : a.severity}, {a.risk_score}đ)
                </span>
                <span className="user-profile-list__meta">{a.message}</span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="user-profile-panel">
        <h2>Lịch sử đăng nhập ({profile.timeline.length})</h2>
        {profile.timeline.length === 0 ? (
          <p className="user-profile-page__muted">Chưa có lần đăng nhập nào.</p>
        ) : (
          <table className="user-profile-table">
            <thead>
              <tr>
                <th>Thời gian</th>
                <th>Kết quả</th>
                <th>Điểm</th>
                <th>Hành động</th>
                <th>Vị trí</th>
                <th>Thiết bị</th>
              </tr>
            </thead>
            <tbody>
              {profile.timeline.map((e) => (
                <tr key={e.id}>
                  <td>{new Date(e.created_at).toLocaleString("vi-VN")}</td>
                  <td className={attemptResult(e).className}>{attemptResult(e).label}</td>
                  <td>{e.hybrid_risk_score ?? "-"}</td>
                  <td>{actionLabel(e.hybrid_action)}</td>
                  <td>{e.city ? `${e.city}, ${e.country}` : e.country ?? "-"}</td>
                  <td>{e.device_type ?? "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </main>
  );
}
