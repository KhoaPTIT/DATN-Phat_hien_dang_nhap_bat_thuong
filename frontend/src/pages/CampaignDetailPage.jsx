import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";

import CampaignGraphView from "../components/CampaignGraphView";
import { apiClient } from "../services/api";
import { familyLabel } from "../services/risk";
import "./CampaignsPage.css";

// Chi tiết một chiến dịch: tài khoản bị nhắm, dòng thời gian, đồ thị liên kết.
export default function CampaignDetailPage() {
  const { campaignId } = useParams();
  // Kết quả gắn với chiến dịch đã tải; đổi chiến dịch thì kết quả cũ không còn khớp nên tự hiện trạng thái đang tải.
  const [loaded, setLoaded] = useState({ campaignId: null, campaign: null, error: null });
  const { campaign, error } = loaded.campaignId === campaignId ? loaded : { campaign: null, error: null };

  useEffect(() => {
    let cancelled = false;
    apiClient
      .get(`/campaigns/${campaignId}`)
      .then((res) => {
        if (!cancelled) setLoaded({ campaignId, campaign: res.data, error: null });
      })
      .catch(() => {
        if (!cancelled) setLoaded({ campaignId, campaign: null, error: "Không tải được chiến dịch (có thể không tồn tại)." });
      });
    return () => {
      cancelled = true;
    };
  }, [campaignId]);

  if (error) {
    return (
      <main className="campaigns-page">
        <Link to="/dashboard/campaigns">← Danh sách chiến dịch</Link>
        <p className="campaigns-page__placeholder">{error}</p>
      </main>
    );
  }

  if (campaign === null) {
    return (
      <main className="campaigns-page">
        <p className="campaigns-page__placeholder">
          <span className="spinner" />
          Đang tải...
        </p>
      </main>
    );
  }

  return (
    <main className="campaigns-page">
      <Link to="/dashboard/campaigns">← Danh sách chiến dịch</Link>
      <h1>{campaign.label}</h1>
      <div className="campaign-detail__summary">
        <span>
          Loại tấn công: <strong>{familyLabel(campaign.attack_family) ?? "-"}</strong>
        </span>
        <span>
          Trạng thái: <span className={`campaigns-status campaigns-status--${campaign.status}`}>{campaign.status === "open" ? "Đang mở" : "Đã đóng"}</span>
        </span>
        <span>
          {campaign.targeted_accounts} tài khoản bị nhắm · {campaign.alert_count} cảnh báo
        </span>
        <span>
          {new Date(campaign.first_seen_at).toLocaleString("vi-VN")} → {new Date(campaign.last_seen_at).toLocaleString("vi-VN")}
        </span>
      </div>

      <div className="campaign-detail__grid">
        <section className="campaign-detail__panel">
          <h2>Dòng thời gian</h2>
          <ul className="campaign-timeline">
            {campaign.timeline.map((item) => (
              <li key={item.alert_id} className={`campaign-timeline__item campaign-timeline__item--${item.severity}`}>
                <strong>{item.username ?? "(tên đăng nhập không tồn tại)"}</strong>
                {item.attack_family ? ` · ${familyLabel(item.attack_family)}` : ""}: {item.message}
                <br />
                <small>
                  {new Date(item.created_at).toLocaleString("vi-VN")} · {item.risk_score}đ
                </small>
              </li>
            ))}
          </ul>
        </section>

        <section className="campaign-detail__panel">
          <h2>Tài khoản bị nhắm</h2>
          <ul className="campaign-accounts">
            {campaign.targeted_usernames.map((name) => (
              <li key={name}>{name}</li>
            ))}
          </ul>
        </section>

        <section className="campaign-detail__panel campaign-detail__panel--graph">
          <h2>Đồ thị liên kết hạ tầng</h2>
          <CampaignGraphView graph={campaign.graph} />
        </section>
      </div>
    </main>
  );
}
