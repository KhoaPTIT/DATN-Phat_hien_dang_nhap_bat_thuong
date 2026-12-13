# Cơ sở dữ liệu

Hệ thống dùng PostgreSQL với 15 bảng, định nghĩa bằng SQLAlchemy trong [`backend/app/models.py`](../backend/app/models.py) và tạo bằng
Alembic migration trong [`backend/alembic/versions/`](../backend/alembic/versions/). Redis chỉ giữ bộ đếm cửa sổ thời gian của rule
engine ([`architecture.md`](architecture.md) mục 1), không lưu dữ liệu lâu dài.

| Nhóm | Bảng |
|---|---|
| Tài khoản và đăng nhập | `users`, `login_events`, `admins` |
| Hồ sơ hành vi | `user_baseline`, `known_devices`, `known_locations`, `user_risk_profiles` |
| Cảnh báo và phản ứng | `alerts`, `campaigns`, `blocklist`, `response_actions`, `otp_challenges` |
| Vận hành | `audit_log`, `model_registry`, `rule_overrides` |

Migration theo thứ tự: `225d336aff2b_initial_schema` (6 bảng gốc), `471a915a7b9c_add_admins_table`,
`1740a9a63e26_add_ml_anomaly_score_to_login_events`, `e1318f3ac8e5_mr12_realtime_integration_...` (ASN, User-Agent, thiết bị, các bảng
phản ứng và đăng ký mô hình), `222f3d1610a6_mr13_alert_intelligence_...` (các cột gộp sự cố và độ ưu tiên của `alerts`,
`users.importance`), `889725c2f003_mr15_user_risk_profiles`,
`c257dbc325be_mr16_otp_challenges`, `832bb849e97d_mr17_rule_overrides`, `7d2c1e5a9b30_mr23_one_incident_one_score` (xoá hai cột điểm
song song của `login_events` và cột `alerts.alert_type`), `a3f9c2d41b7e_audit_login_authenticated`, `c51e7b2a9d04_login_risk_evidence`.

## users

Tài khoản của web app mẫu, không phải tài khoản quản trị.

| Cột | Kiểu | Ghi chú |
|---|---|---|
| id | INTEGER PK | |
| username | VARCHAR(64) | UNIQUE, có chỉ mục |
| password_hash | VARCHAR(255) | bcrypt, không lưu mật khẩu dạng rõ |
| email | VARCHAR(255) | nullable; địa chỉ nhận OTP khi không đặt `OTP_DEMO_RECIPIENT` |
| created_at | TIMESTAMPTZ | mặc định now() |
| importance | FLOAT | mặc định 1.0, hệ số nhân trong công thức ưu tiên cảnh báo (`alert_intelligence.priority_score`). Dữ liệu demo không phân biệt tài khoản quan trọng nên mọi tài khoản bằng nhau |

## login_events

Mọi lần thử đăng nhập, cả thành công lẫn thất bại. Đây là bảng trung tâm của hệ thống.

| Cột | Kiểu | Ghi chú |
|---|---|---|
| id | INTEGER PK | |
| user_id | INTEGER FK → users.id | nullable; NULL khi `attempted_username` không tồn tại (vẫn phải ghi để phát hiện dò tài khoản) |
| attempted_username | VARCHAR(64) | tên đăng nhập thực sự được gửi lên, kể cả khi không tồn tại |
| success | BOOLEAN | mật khẩu đúng |
| authenticated | BOOLEAN | nullable; đã thật sự vào được (qua cả bước OTP nếu có). NULL nghĩa là không theo dõi, coi như `success`. Lịch sử thành công đọc qua `completed_login()` để kẻ có mật khẩu nhưng bỏ dở bước OTP không biến thiết bị của mình thành "thiết bị quen" |
| ip_address | VARCHAR(45) | đủ chỗ cho IPv6 |
| user_agent | TEXT | nullable |
| device_fingerprint | VARCHAR(128) | nullable, băm từ User-Agent |
| country | VARCHAR(2) | mã quốc gia ISO, nullable (NULL khi tra GeoIP thất bại) |
| city | VARCHAR(128) | nullable |
| latitude / longitude | FLOAT | nullable |
| asn | INTEGER | nullable, có chỉ mục, tra bằng GeoLite2-ASN; NULL với IP riêng hoặc IP không có trong cơ sở dữ liệu |
| os_name / browser_name | VARCHAR(64) | nullable, phân tích từ User-Agent (`app/utils/device.py`), cùng bộ giá trị với RBA |
| device_type | VARCHAR(16) | nullable: `mobile`\|`desktop`\|`tablet`\|`bot`\|`unknown` |
| hybrid_risk_score | INTEGER | nullable, 0-100, điểm rủi ro duy nhất của lần thử; NULL khi khối chấm điểm lỗi |
| hybrid_action | VARCHAR(16) | nullable: `allow`\|`alert`\|`step_up`\|`lock`; `step_up` và `lock` được thực thi (xem `response_actions`, `otp_challenges`) |
| risk_evidence | JSON | nullable, bằng chứng rút gọn của lần chấm, ghi cả khi điểm dưới ngưỡng cảnh báo; NULL khi chấm điểm lỗi |
| is_synthetic | BOOLEAN | mặc định false, đánh dấu dữ liệu giả lập |
| created_at | TIMESTAMPTZ | mặc định now() |

Chỉ mục: `(user_id, created_at)`, `ip_address`, `asn`.

## user_baseline

Hồ sơ hành vi bình thường của từng tài khoản, quan hệ 1-1 với `users`.

Ba bảng `user_baseline`, `known_devices`, `known_locations` chỉ được cập nhật từ lần đăng nhập thật sự vào được: được cho qua
(`allow`/`alert`), hoặc phải xác thực thêm (`step_up`) và đã nhập đúng mã OTP. Lần đúng mật khẩu nhưng bị khoá (`lock`) không được ghi,
để máy của người đoán trúng mật khẩu không trở thành thiết bị quen.

| Cột | Kiểu | Ghi chú |
|---|---|---|
| user_id | INTEGER PK, FK → users.id | |
| avg_login_hour | FLOAT | giờ đăng nhập trung bình (0-23.99), nullable cho tới khi đủ dữ liệu |
| stddev_login_hour | FLOAT | độ lệch chuẩn của giờ đăng nhập |
| successful_login_count | INTEGER | mặc định 0, dùng để xác định tài khoản còn ở chế độ học hay không (< 10) |
| first_login_at | TIMESTAMPTZ | nullable, dùng để xác định đã đủ 7 ngày chưa |
| updated_at | TIMESTAMPTZ | tự cập nhật |

## known_devices

| Cột | Kiểu | Ghi chú |
|---|---|---|
| id | INTEGER PK | |
| user_id | INTEGER FK → users.id | có chỉ mục |
| device_fingerprint | VARCHAR(128) | |
| user_agent | TEXT | nullable |
| first_seen_at / last_seen_at | TIMESTAMPTZ | |

## known_locations

| Cột | Kiểu | Ghi chú |
|---|---|---|
| id | INTEGER PK | |
| user_id | INTEGER FK → users.id | có chỉ mục |
| country | VARCHAR(2) | nullable |
| city | VARCHAR(128) | nullable |
| first_seen_at / last_seen_at | TIMESTAMPTZ | |

## alerts

Mỗi hàng là một sự cố: chuỗi lần thử bị đánh giá khác `allow` của cùng tài khoản (hoặc cùng IP khi tên không tồn tại), mỗi lần cách lần
trước không quá 15 phút ([`architecture.md`](architecture.md) mục 2).

| Cột | Kiểu | Ghi chú |
|---|---|---|
| id | INTEGER PK | |
| login_event_id | INTEGER FK → login_events.id | có chỉ mục, lần thử đầu tiên của sự cố |
| user_id | INTEGER FK → users.id | nullable (tên đăng nhập không tồn tại thì không có user) |
| severity | VARCHAR(16) | `medium` (hành động nặng nhất là `alert`) \| `high` (`step_up`/`lock`); dữ liệu cũ có thể là `low` |
| risk_score | INTEGER | điểm cao nhất của sự cố |
| message | TEXT | mô tả hiển thị trực tiếp trên dashboard |
| rule_id | VARCHAR(64) | nullable, luật đại diện của sự cố (mã trong `app/detection/engine/registry.py`); NULL nếu chỉ có bằng chứng từ mô hình |
| attack_family | VARCHAR(64) | nullable, họ tấn công gợi ý (`alert_intelligence.suggest_attack_family`): một trong 4 nhóm luật của rule engine (ưu tiên khi có luật hoặc danh tiếng khớp) hoặc nhãn thành phần mô hình (khi không luật nào khớp); chỉ là gợi ý |
| attack_family_confidence | FLOAT | nullable, độ tin cậy [0,1] của `attack_family`, bằng trọng số của bằng chứng dẫn đầu |
| explanation | JSON | nullable, trạng thái của sự cố (`alert_intelligence.Incident`): `contributions` (bằng chứng của mọi lần thử, mỗi nguồn giữ trọng số lớn nhất), `action` (hành động nặng nhất, dùng để phát hiện leo thang), `forced_by`, `lead_rule`, `evidence` (chi tiết theo luật, ví dụ hai đầu đường bay của di chuyển bất khả thi). Cảnh báo cũ có `legacy_alert_type` giữ giá trị của cột `alert_type` đã xoá |
| campaign_id | INTEGER FK → campaigns.id | nullable, chiến dịch mà sự cố thuộc về |
| status | VARCHAR(16) | mặc định `open`: `open`\|`acknowledged`\|`resolved`\|`false_positive` |
| feedback | TEXT | nullable, ghi chú ngắn của quản trị viên (`POST /alerts/{id}/feedback`); khi có phản hồi, `status` chuyển sang `resolved` hoặc `false_positive`, làm nguồn cho `user_risk_profiles` |
| occurrence_count | INTEGER | mặc định 1, số lần thử trong sự cố |
| last_seen_at | TIMESTAMPTZ | nullable, lần thử gần nhất của sự cố, mốc của cửa sổ 15 phút; `created_at` giữ lần đầu tiên |
| priority_score | FLOAT | nullable, `novelty_level × attack_family_confidence × users.importance`; tiêu chí sắp xếp mặc định của `GET /alerts` (NULL xếp cuối) |
| resolved | BOOLEAN | mặc định false, giữ để tương thích ngược với `status` |
| resolved_at | TIMESTAMPTZ | nullable |
| created_at | TIMESTAMPTZ | có chỉ mục; `GET /alerts?sort=recent` sắp theo cột này |

Chỉ mục `ix_alerts_open_incident (user_id, status, last_seen_at)` dùng để tìm sự cố đang mở trước khi ghi mỗi lần chấm.

## admins

Tài khoản quản trị, tách biệt hoàn toàn với `users` (không có khoá ngoại giữa hai bảng).

| Cột | Kiểu | Ghi chú |
|---|---|---|
| id | INTEGER PK | |
| username | VARCHAR(64) | UNIQUE, có chỉ mục |
| password_hash | VARCHAR(255) | bcrypt |
| created_at | TIMESTAMPTZ | mặc định now() |

Tài khoản quản trị được tạo bằng script (không có giao diện tạo): `python -m scripts.create_admin --username admin --password "..."`.

## campaigns

Gom nhiều cảnh báo được coi là cùng một đợt tấn công vào nhiều tài khoản dùng chung hạ tầng (IP hoặc ASN, trong 24 giờ,
`app/detection/campaign_correlation.py`). Khác với việc gộp sự cố (`alerts.occurrence_count`) chỉ trong một tài khoản/IP. Pipeline gán
`alerts.campaign_id` ngay khi cảnh báo mới khớp hạ tầng với cảnh báo của tài khoản khác trong cửa sổ, theo kiểu tăng dần: mở rộng chiến
dịch đang có, không gộp hai chiến dịch đã tách khi có cảnh báo bắc cầu đến sau ([`campaign-correlation.md`](campaign-correlation.md)).

| Cột | Kiểu | Ghi chú |
|---|---|---|
| id | INTEGER PK | |
| label | VARCHAR(128) | sinh tự động: `"Chiến dịch qua ASN <n>"` (ưu tiên) hoặc `"Chiến dịch qua IP <ip>"` khi không biết ASN |
| attack_family | VARCHAR(64) | nullable, lấy từ cảnh báo đầu tiên có giá trị này khi gia nhập chiến dịch, không tính lại |
| status | VARCHAR(16) | mặc định `open`: `open`\|`closed` (chưa có API đóng chiến dịch) |
| alert_count | INTEGER | mặc định 0 |
| first_seen_at / last_seen_at | TIMESTAMPTZ | |
| created_at | TIMESTAMPTZ | mặc định now() |

## blocklist

Danh sách khoá tạm và chặn. Luồng đăng nhập nạp bảng này vào bộ nhớ (`app.detection.engine.intel.Blocklist`) mỗi lần chấm điểm, có bộ
nhớ đệm 15 giây (`app/detection/rule_engine_runtime.refresh_blocklist`), để không phải truy vấn SQL cho mỗi lần đăng nhập. `POST /login`
từ chối ngay (HTTP 423) nếu nguồn có mục còn hiệu lực, trước cả khi kiểm tra mật khẩu. Mục có thể do quản trị viên thêm (`POST /blocklist`)
hoặc do pipeline tự thêm khi hành động là `lock` (`added_by="system"`, luôn có `expires_at` sau 30 phút,
`app/detection/response_execution.LOCK_TTL`).

| Cột | Kiểu | Ghi chú |
|---|---|---|
| id | INTEGER PK | |
| kind | VARCHAR(16) | `ip`\|`cidr`\|`asn`\|`username` |
| value | VARCHAR(128) | đã chuẩn hoá (`Blocklist._normalize`): IP/CIDR dạng chính tắc, ASN là số, tên đăng nhập viết thường |
| reason | TEXT | nullable |
| added_by | VARCHAR(64) | mặc định `admin` |
| expires_at | TIMESTAMPTZ | nullable, NULL là vĩnh viễn; so với thời điểm của sự kiện, không phải giờ hệ thống |
| created_at | TIMESTAMPTZ | mặc định now() |

Ràng buộc UNIQUE (kind, value).

## response_actions

Hành động ứng phó khi điểm gộp đạt `step_up`/`lock` hoặc khi luật ép hành động. `status = 'recommended'` khi chỉ ghi nhận đề xuất (đã có
hàng cùng cảnh báo từ trước và sự cố không leo thang). `status = 'executed'` khi đã thực thi: `lock` tạo hoặc gia hạn mục `blocklist`,
`step_up` tạo `otp_challenges`, kèm `executed_at`.

| Cột | Kiểu | Ghi chú |
|---|---|---|
| id | INTEGER PK | |
| login_event_id | INTEGER FK → login_events.id | nullable, có chỉ mục |
| alert_id | INTEGER FK → alerts.id | nullable |
| user_id | INTEGER FK → users.id | nullable |
| action | VARCHAR(16) | `step_up`\|`lock` |
| status | VARCHAR(16) | mặc định `recommended`: `recommended`\|`executed`\|`reverted` |
| reason | TEXT | nullable |
| created_by | VARCHAR(64) | mặc định `system` |
| created_at | TIMESTAMPTZ | mặc định now() |
| executed_at | TIMESTAMPTZ | nullable |

## audit_log

Nhật ký thao tác. `actor='system'` khi hệ thống tự ghi: tạo `response_actions` (`recommend_step_up`, `recommend_lock`), thực thi
(`execute_lock`, `execute_step_up`), từ chối ở cổng (`reject_blocked_login`, `target_type='blocklist'`, không có `login_event` vì bị
chặn trước khi ghi). `actor` là tên quản trị viên khi thao tác tay: phản hồi cảnh báo (`feedback_correct`, `feedback_false_positive`), chặn
thủ công (`manual_block`), mở khoá (`unlock`, `detail` giữ toàn bộ thông tin mục chặn trước khi xoá hàng). Các lần đăng nhập quản trị và
lần nhập sai OTP (`verify_otp_failed`) cũng được ghi vào bảng này.

| Cột | Kiểu | Ghi chú |
|---|---|---|
| id | INTEGER PK | |
| actor | VARCHAR(64) | `system` hoặc tên quản trị viên |
| action | VARCHAR(64) | |
| target_type | VARCHAR(32) | nullable: `login_event`\|`alert`\|`blocklist`\|... |
| target_id | INTEGER | nullable |
| detail | JSON | nullable |
| created_at | TIMESTAMPTZ | có chỉ mục |

## model_registry

Phiên bản mô hình đã và đang nạp. Ứng dụng tự đăng ký khi khởi động nếu tệp mô hình có trên đĩa và bảng chưa có hàng nào
(`app/detection/model_registry.ensure_registered`). Nếu nạp lỗi (thiếu tệp, `feature_signature` lệch), `app/detection/hybrid_runtime.py`
bỏ qua thành phần học máy và ứng dụng vẫn chạy.

| Cột | Kiểu | Ghi chú |
|---|---|---|
| id | INTEGER PK | |
| name | VARCHAR(64) | `"hybrid_cp2"` |
| version | VARCHAR(64) | `"cp2"` |
| artifact_path | TEXT | đường dẫn tệp `.joblib` |
| profile_path | TEXT | nullable, hồ sơ hiệu chỉnh (trọng số luật, ngưỡng, hiệu chỉnh xác suất; `app/detection/hybrid/profiles/*.json`) |
| feature_signature | VARCHAR(32) | nullable, `ml.rba.features.feature_signature()` lúc huấn luyện, dùng để phát hiện lệch phiên bản đặc trưng |
| metrics | JSON | nullable |
| is_active | BOOLEAN | mặc định false |
| trained_at | TIMESTAMPTZ | nullable |
| created_at | TIMESTAMPTZ | mặc định now() |

Ràng buộc UNIQUE (name, version).

## user_risk_profiles

Ngưỡng thích nghi theo từng tài khoản, suy ra định kỳ từ `alerts.status` và `feedback` (`backend/scripts/retrain_from_feedback.py`), không
tính ngay lúc quản trị viên bấm phản hồi. Tài khoản có dưới 3 phản hồi (`adaptive_threshold.MIN_FEEDBACK_FOR_PERSONAL_THRESHOLD`) không có
hàng ở đây và dùng ngưỡng nhóm. Ngưỡng chỉ được nới (`threshold_delta` luôn ≥ 0), không bao giờ tự thắt chặt dưới ngưỡng nhóm.

| Cột | Kiểu | Ghi chú |
|---|---|---|
| user_id | INTEGER PK, FK → users.id | |
| threshold_delta | FLOAT | mặc định 0.0, cộng vào cả ba mốc `alert_at`/`step_up_at`/`lock_at` khi chấm điểm tài khoản này (`adaptive_threshold.apply_delta`) |
| feedback_count | INTEGER | mặc định 0, tổng số cảnh báo đã có phản hồi (`resolved` và `false_positive`) |
| false_positive_count | INTEGER | mặc định 0, số phản hồi "báo nhầm" |
| updated_at | TIMESTAMPTZ | tự cập nhật |

## otp_challenges

Bước xác thực thêm khi hành động là `step_up` (mật khẩu đã đúng). Mỗi lần gửi mã là một hàng mới; `created_at` dùng để giới hạn tần suất
gửi. Cách gửi mã qua email: [`otp-email.md`](otp-email.md). Xác thực qua `POST /login/verify-otp` với cùng một thông báo lỗi cho mọi lý do
thất bại (không tồn tại, hết hạn, quá số lần thử, sai mã, đã dùng).

| Cột | Kiểu | Ghi chú |
|---|---|---|
| id | INTEGER PK | |
| login_event_id | INTEGER FK → login_events.id | không null, có chỉ mục; lần đăng nhập đã sinh ra thử thách |
| user_id | INTEGER FK → users.id | không null |
| code_hash | VARCHAR(255) | HMAC-SHA256 của mã gắn với id thử thách (`response_execution.hash_otp_code`); hàng cũ băm bằng bcrypt vẫn kiểm được |
| expires_at | TIMESTAMPTZ | không null, `OTP_TTL` = 5 phút kể từ lúc tạo |
| verified_at | TIMESTAMPTZ | nullable; đã có giá trị thì mọi lần thử sau đều bị từ chối (không dùng lại được) |
| attempts | INTEGER | mặc định 0, tăng 1 sau mỗi lần sai (kể cả khi đã hết hạn); từ `OTP_MAX_ATTEMPTS` (5) trở đi thì từ chối cả khi gửi đúng mã |
| created_at | TIMESTAMPTZ | mặc định now() |

## rule_overrides

Ghi đè chế độ (`enforce`\|`shadow`\|`off`) và tham số của một luật, do quản trị viên đặt qua `PUT/DELETE /rules`. Luật không có hàng ở
đây dùng mặc định của sổ đăng ký. Bảng được nạp lại thành `RuleConfig` mỗi lần chấm, bộ nhớ đệm 15 giây
(`app/detection/rule_engine_runtime.refresh_rule_config`).

| Cột | Kiểu | Ghi chú |
|---|---|---|
| rule_id | VARCHAR(64) PK | mã luật (`app/detection/engine/registry.REGISTRY`) |
| mode | VARCHAR(16) | nullable: `enforce`\|`shadow`\|`off`; NULL là dùng `default_mode` của sổ đăng ký |
| params | JSON | nullable; ghi đè toàn bộ bộ tham số, không gộp từng khoá với lần ghi đè trước; NULL là dùng `defaults()` |
| updated_by | VARCHAR(64) | tên quản trị viên |
| updated_at | TIMESTAMPTZ | tự cập nhật |
