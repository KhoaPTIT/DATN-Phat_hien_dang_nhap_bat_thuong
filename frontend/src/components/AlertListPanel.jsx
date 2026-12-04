import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { apiClient } from "../services/api";
import { actionLabel, alertTitle, evidenceGroupLabel, familyLabel, incidentAction, ML_FAMILIES } from "../services/risk";
import "./AlertListPanel.css";

const PAGE_SIZE = 15;
const EMPTY_FILTERS = { attack_family: "", rule_id: "", status: "" };

function buildParams(filters) {
  const params = { page: 1, page_size: PAGE_SIZE };
  if (filters.attack_family) params.attack_family = filters.attack_family;
  if (filters.rule_id) params.rule_id = filters.rule_id;
  if (filters.status) params.status = filters.status;
  return params;
}

// Nhóm luật theo danh mục, giữ thứ tự của GET /rules.
function groupRules(rules) {
  const groups = new Map();
  for (const rule of rules) {
    if (!groups.has(rule.category)) groups.set(rule.category, []);
    groups.get(rule.category).push(rule);
  }
  return [...groups.entries()];
}

// Danh sách cảnh báo (GET /alerts), cập nhật qua WebSocket.
// - Nút "Đúng"/"Báo nhầm" chỉ ghi phản hồi; ngưỡng riêng của tài khoản được backend tính lại định kỳ.
// - Đang lọc thì không tự chèn cảnh báo mới vì chưa chắc nó khớp bộ lọc.
// - Cảnh báo của cùng một sự cố có cùng id: thay dòng cũ và đưa lên đầu.
export default function AlertListPanel({ latestAlert }) {
  const [alerts, setAlerts] = useState(null);
  const [error, setError] = useState(null);
  const [submittingId, setSubmittingId] = useState(null);
  const [filters, setFilters] = useState(EMPTY_FILTERS);
  const [rules, setRules] = useState([]);
  const hasActiveFilters = Object.values(filters).some((v) => v !== "");
  const ruleGroups = groupRules(rules);

  // Danh sách luật cho ô lọc (tên tiếng Việt, gửi đi mã luật). Không tải được thì ô lọc luật chỉ còn "tất cả".
  useEffect(() => {
    apiClient
      .get("/rules")
      .then((res) => setRules(res.data))
      .catch(() => {});
  }, []);

  useEffect(() => {
    let cancelled = false;
    apiClient
      .get("/alerts", { params: buildParams(filters) })
      .then((res) => {
        if (cancelled) return;
        setAlerts(res.data.items);
        setError(null); // lỗi tạm thời không được dính lại sau lần tải thành công
      })
      .catch(() => {
        if (!cancelled) setError("Không tải được cảnh báo.");
      });
    return () => {
      cancelled = true;
    };
  }, [filters]);

  useEffect(() => {
    if (!latestAlert || hasActiveFilters) return;
    setAlerts((prev) => [latestAlert, ...(prev ?? []).filter((a) => a.id !== latestAlert.id)].slice(0, PAGE_SIZE));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [latestAlert]);

  function updateFilter(key, value) {
    setFilters((prev) => ({ ...prev, [key]: value }));
  }

  function submitFeedback(alertId, correct) {
    setSubmittingId(alertId);
    apiClient
      .post(`/alerts/${alertId}/feedback`, { correct })
      .then((res) => {
        setAlerts((prev) => (prev ?? []).map((a) => (a.id === alertId ? { ...a, status: res.data.status } : a)));
      })
      .catch(() => {
        setError("Không gửi được phản hồi, thử lại sau.");
      })
      .finally(() => setSubmittingId(null));
  }

  return (
    <section className="dashboard-panel" aria-label="Danh sách cảnh báo">
      <h2>Cảnh báo</h2>
      <div className="alert-list__filters">
        <select value={filters.attack_family} onChange={(e) => updateFilter("attack_family", e.target.value)}>
          <option value="">Loại tấn công: tất cả</option>
          <optgroup label="Theo luật">
            {ruleGroups.map(([category]) => (
              <option key={category} value={category}>
                {category}
              </option>
            ))}
          </optgroup>
          <optgroup label="Theo mô hình học máy">
            {ML_FAMILIES.map((family) => (
              <option key={family} value={family}>
                {familyLabel(family)}
              </option>
            ))}
          </optgroup>
        </select>
        <select value={filters.rule_id} onChange={(e) => updateFilter("rule_id", e.target.value)}>
          <option value="">Luật: tất cả</option>
          {ruleGroups.map(([category, items]) => (
            <optgroup key={category} label={category}>
              {items.map((rule) => (
                <option key={rule.id} value={rule.id}>
                  {rule.title}
                </option>
              ))}
            </optgroup>
          ))}
        </select>
        <select value={filters.status} onChange={(e) => updateFilter("status", e.target.value)}>
          <option value="">Trạng thái: tất cả</option>
          <option value="open">Chưa xử lý</option>
          <option value="resolved">Đã xác nhận đúng</option>
          <option value="false_positive">Báo nhầm</option>
        </select>
        {hasActiveFilters && (
          <button type="button" className="alert-list__clear-filters" onClick={() => setFilters(EMPTY_FILTERS)}>
            Xoá lọc
          </button>
        )}
      </div>
      <div className="dashboard-panel__body alert-list">
        {error && <p className="dashboard-panel__placeholder">{error}</p>}
        {!error && alerts === null && (
          <p className="dashboard-panel__placeholder">
            <span className="spinner" />
            Đang tải...
          </p>
        )}
        {!error && alerts !== null && alerts.length === 0 && (
          <p className="dashboard-panel__placeholder">{hasActiveFilters ? "Không có cảnh báo nào khớp bộ lọc." : "Chưa có cảnh báo nào."}</p>
        )}
        {!error && alerts !== null && alerts.length > 0 && (
          <ul className="alert-list__items">
            {alerts.map((alert) => {
              const action = incidentAction(alert);
              const evidence = alert.explanation?.contributions ?? [];
              return (
              <li key={alert.id} className={`alert-list__item alert-list__item--${alert.severity}`}>
                <strong>{alertTitle(alert)}</strong> ({action ? actionLabel(action) : alert.severity}, {alert.risk_score}đ
                {alert.occurrence_count > 1 ? `, ${alert.occurrence_count} lần thử` : ""})
                {alert.user_id ? <Link to={`/dashboard/users/${alert.user_id}`}> · hồ sơ</Link> : null}
                {alert.campaign_id ? <Link to={`/dashboard/campaigns/${alert.campaign_id}`}> · chiến dịch</Link> : null}
                <br />
                {alert.message}
                {evidence.length > 0 && (
                  <details className="alert-list__evidence">
                    <summary>Bằng chứng ({evidence.length})</summary>
                    <ul>
                      {evidence.map((c) => (
                        <li key={c.source}>
                          {c.label.replace(/[.\s]+$/, "")}: {Math.round(c.weight * 100)}% <span className="alert-list__evidence-group">({evidenceGroupLabel(c.group)})</span>
                        </li>
                      ))}
                    </ul>
                  </details>
                )}
                <div className="alert-list__feedback">
                  {alert.status === "open" ? (
                    <>
                      <button type="button" disabled={submittingId === alert.id} onClick={() => submitFeedback(alert.id, true)}>
                        Đúng
                      </button>
                      <button type="button" disabled={submittingId === alert.id} onClick={() => submitFeedback(alert.id, false)}>
                        Báo nhầm
                      </button>
                    </>
                  ) : (
                    <span className="alert-list__feedback-done">
                      {alert.status === "false_positive" ? "Đã xác nhận: báo nhầm" : alert.status === "resolved" ? "Đã xác nhận: đúng" : alert.status}
                    </span>
                  )}
                </div>
              </li>
              );
            })}
          </ul>
        )}
      </div>
    </section>
  );
}
