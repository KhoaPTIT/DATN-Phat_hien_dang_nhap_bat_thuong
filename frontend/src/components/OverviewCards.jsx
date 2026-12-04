import "./OverviewCards.css";

import { ACTION_COLORS } from "../services/risk";

// Hàng thẻ số đầu dashboard. `key` theo giá trị để con số nháy lại khi thay đổi.
function Card({ label, value, note, color }) {
  return (
    <div className="overview-card" style={color ? { borderTopColor: color } : undefined}>
      <span className="overview-card__label">{label}</span>
      <strong key={value} className="overview-card__value" style={color ? { color } : undefined}>
        {value}
      </strong>
      {note && <span className="overview-card__note">{note}</span>}
    </div>
  );
}

export default function OverviewCards({ overview, windowLabel }) {
  if (!overview) {
    return (
      <div className="overview-cards overview-cards--loading">
        <span className="spinner" />
        Đang tải số liệu...
      </div>
    );
  }

  const { totals, active_blocks: blocks } = overview;
  const scored = totals.attempts - totals.unscored;
  const pct = (n) => (scored > 0 ? `${Math.round((n / scored) * 100)}% số lần thử` : "");

  return (
    <section className="overview-cards" aria-label={`Số liệu ${windowLabel} qua`}>
      <Card
        label={`Lần thử (${windowLabel})`}
        value={totals.attempts}
        note={`${totals.failed} lần sai mật khẩu${totals.synthetic_history > 0 ? ` (không tính ${totals.synthetic_history} lần lịch sử nạp sẵn)` : ""}`}
      />
      <Card label="Cho qua" value={totals.allow} note={pct(totals.allow)} color={ACTION_COLORS.allow} />
      <Card label="Cảnh báo" value={totals.alert} note={pct(totals.alert)} color={ACTION_COLORS.alert} />
      <Card label="Xác thực thêm (OTP)" value={totals.step_up} note={pct(totals.step_up)} color={ACTION_COLORS.step_up} />
      <Card
        label="Bị khoá"
        value={totals.lock}
        note={totals.rejected_while_blocked > 0 ? `${pct(totals.lock)}, ${totals.rejected_while_blocked} lần bị từ chối khi đang khoá` : pct(totals.lock)}
        color={ACTION_COLORS.lock}
      />
      <Card
        label="Đang khoá"
        value={blocks.total}
        note={blocks.total > 0 ? `${blocks.ip} IP, ${blocks.username} tài khoản${blocks.other ? `, ${blocks.other} khác` : ""}` : "không có"}
        color={blocks.total > 0 ? ACTION_COLORS.lock : undefined}
      />
    </section>
  );
}
