# Quyết định kiến trúc & API contract

Ghi lại theo yêu cầu checklist mục 1.1. Đây là quyết định làm việc của nhóm -
**chưa đối chiếu với tài liệu "Kế hoạch đồ án" gốc** (chưa có trong repo lúc viết
tài liệu này). Chỗ nào tài liệu gốc quy định khác, sửa lại theo tài liệu gốc và
xoá dòng ghi chú "giả định" tương ứng.

## 1. Sơ đồ kiến trúc tóm tắt

```
Web app mẫu (React)                Attack-sim scripts
        │  POST /login                     │  POST /login (giả lập)
        ▼                                   ▼
                     FastAPI backend
                            │
                 ┌──────────┼──────────┐
                 ▼          ▼          ▼
           Ghi login_events   Redis      GeoIP (.mmdb)
                 │        (đếm fail)         │
                 └──────────┬───────────────┘
                             ▼
                    Detection engine
              (rule-based → behavioral → ML)
                             │
      một điểm rủi ro + một cảnh báo/sự cố
                             │
                    WebSocket (JWT) ──────▶ Dashboard (React)
                             │
                     Admin API (JWT) ──────▶ Dashboard (bảng log, biểu đồ)
```

- **Web app mẫu**: nơi người dùng cuối đăng nhập, mục tiêu bị tấn công (brute force, credential stuffing...).
- **Backend**: một service FastAPI duy nhất, chứa cả API đăng nhập, admin API, detection engine và WebSocket, không tách microservice (quy mô đồ án không cần).
- **Dashboard**: React riêng, chỉ admin đăng nhập được (JWT riêng, tách khỏi tài khoản web app mẫu).

## 2. Quy ước API chung

- Định dạng: JSON, `snake_case` cho mọi field.
- Thời gian: ISO 8601, UTC, có hậu tố `Z`, ví dụ `"2026-09-14T10:23:00Z"`. Backend lưu và trả về UTC; frontend tự convert sang giờ local khi hiển thị.
- Lỗi: theo mặc định của FastAPI, `{"detail": "<thông báo>"}`, HTTP status code phản ánh đúng loại lỗi (400/401/403/404/422/500).
- Phân trang: query param `page` (bắt đầu từ 1) và `page_size` (mặc định 20, tối đa 100). Response bọc trong `{"items": [...], "total": N, "page": N, "page_size": N}`.
- Auth: 2 hệ thống tách biệt hoàn toàn -
  - Tài khoản **web app mẫu** (`users` table): không có quyền admin, không gọi được API quản trị.
  - Tài khoản **admin** (chưa có bảng riêng), đăng nhập qua `/admin/login`, nhận JWT, dùng cho toàn bộ route quản trị + WebSocket.

## 3. Endpoint (theo từng tuần triển khai)

| Endpoint | Tuần | Mô tả |
|---|---|---|
| `GET /health` | 1 | Kiểm tra service + kết nối DB |
| `POST /login` | 2 | Đăng nhập web app mẫu, ghi `login_events` |
| `POST /admin/login` | 5→32 | Đăng nhập admin (bảng `admins` riêng), trả JWT (`jwt_expire_minutes` = 60). ≥ 10 lần sai/15 phút từ một IP hoặc ≥ 5 lần sai/15 phút vào một tên (IP quen và IP lạ đếm riêng) → **429** kèm `Retry-After` (giây); mọi lần thử ghi `audit_log` |
| `GET /admin/login-attempts` | 32 | Các lần đăng nhập quản trị gần nhất (`?limit=`, mặc định 50, tối đa 200): thời điểm, kết quả `success`\|`failed`\|`rejected`, tên, IP, User-Agent, IP quen hay lạ, phạm vi bị từ chối. **Có JWT bắt buộc** |
| `GET /login-events` | 4→5→8→23 | Danh sách log, phân trang + lọc (`username`, `success`, `is_synthetic`, nâng cấp sau Tuần 7; `action` = allow\|alert\|step_up\|lock thay `risk_level`). Mỗi lần thử một điểm (`hybrid_risk_score`) và một hành động (`hybrid_action`); phản hồi kèm `action_bands` (ngưỡng đang dùng). **Có JWT bắt buộc** |
| `GET /dashboard/overview` | - | Số liệu nhanh cho dashboard trong cửa sổ `?minutes=` (5-10080, mặc định 60): số lần thử thật theo hành động (lịch sử giả lập nạp sẵn đếm riêng ở `synthetic_history`) (`allow`/`alert`/`step_up`/`lock`, chưa chấm), số lần sai, số lần bị từ chối ngay ở cửa vì đang khoá (đếm từ `audit_log`), số mục đang khoá theo loại; tối đa 500 lần thử gần nhất (thời điểm, tên, IP, điểm, hành động, thành phố, toạ độ) cho biểu đồ chấm và bản đồ; kèm `action_bands`. **Có JWT bắt buộc** |
| `GET /alerts` | 4→5→13→17→23 | Danh sách cảnh báo, phân trang, mặc định sắp theo ưu tiên (`?sort=priority`\|`recent`); lọc `?attack_family=`\|`rule_id=`\|`campaign_id=`\|`status=`. một cảnh báo = một sự cố, không còn `alert_type`; `explanation` liệt kê mọi bằng chứng. **Có JWT bắt buộc** |
| `GET /campaigns` | 14 | Danh sách chiến dịch (nhiều tài khoản chung hạ tầng), phân trang, lọc `?status=`. **Có JWT bắt buộc** |
| `GET /campaigns/{id}` | 14 | Chi tiết một chiến dịch: timeline, tài khoản bị nhắm, đồ thị liên kết user-IP-ASN-thiết bị. **Có JWT bắt buộc** |
| `POST /alerts/{id}/feedback` | 15 | "Đúng"/"Báo nhầm" (`{correct, note?}`), ghi `alerts.status`/`feedback` + `audit_log`; ngưỡng thích nghi tính lại định kỳ, không phải ngay lúc gọi. **Có JWT bắt buộc** |
| `POST /login/verify-otp` | 16 | Xác thực bước OTP khi `POST /login` trả `step_up_required=true` (`{challenge_id, challenge_token, code}`) |
| `POST /login/resend-otp` | 16 | Gửi lại mã OTP cho phiên đang chờ (`{challenge_id, challenge_token}`), giới hạn tần suất |
| `GET /blocklist` | 16 | Danh sách khoá tạm/chặn (`?active_only=`, mặc định `true`), phân trang. **Có JWT bắt buộc** |
| `DELETE /blocklist/{id}` | 16 | Mở khoá trước hạn, ghi `audit_log` rồi xoá hàng, vô hiệu cache 15s ngay. **Có JWT bắt buộc** |
| `GET /rules` | 17 | Danh sách mọi luật kèm trạng thái hiệu lực (mặc định ghép ghi đè, nếu có). **Có JWT bắt buộc** |
| `PUT /rules/{id}` | 17 | Bật/tắt + chỉnh tham số một luật (`{mode?, params?}`, chỉ field có mặt mới đổi). **Có JWT bắt buộc** |
| `DELETE /rules/{id}` | 17 | Khôi phục mặc định của sổ đăng ký (xoá hẳn ghi đè). **Có JWT bắt buộc** |
| `GET /model-health` | 17 | Chỉ còn API, không có trang giao diện. Phiên bản mô hình đã đăng ký + trôi (PSI) của chính hệ thống: 300 lần thử đầu so với 300 gần nhất, theo đặc trưng và theo điểm `hybrid_cp2`; khoảng cách train RBA → hệ thống (`rba_gap_*`) và độ lệch miền đang dùng / ước lượng từ log thật (`domain_shift`); `?refresh=` bỏ qua cache 10 phút. **Có JWT bắt buộc** |
| `GET /users/{id}/profile` | 17 | Hồ sơ user: timeline (50 gần nhất), alert (20 gần nhất), thiết bị/quốc gia quen, ngưỡng rủi ro riêng, `action_bands` = ngưỡng đang áp cho tài khoản này (ngưỡng nhóm + phần nới riêng). **Có JWT bắt buộc** |
| `WS /ws/alerts` | 5→32 | Đẩy cảnh báo real-time, xác thực bằng JWT khi handshake qua header `Sec-WebSocket-Protocol: bearer, <jwt>` (trình duyệt: `new WebSocket(url, ["bearer", token])`; máy chủ chọn lại subprotocol `bearer`). không nhận `?token=` |

**Đã sửa** (trước đó là rủi ro chấp nhận): JWT qua query param của WebSocket bị uvicorn ghi nguyên văn vào access log. API
`WebSocket` của trình duyệt không đặt được header tuỳ ý nhưng đặt được danh sách subprotocol, token đi ở đó, không nằm trong URL.
Chi tiết: [`security-review.md`](security-review.md).

**Rủi ro đã biết khác (`TRUST_FORWARDED_FOR`):** `POST /login`
đọc IP nguồn từ header `X-Forwarded-For` thay vì IP TCP thật khi biến môi
trường `TRUST_FORWARDED_FOR=true`: chỉ để script `attack-sim/impossible_travel.py`
giả lập vị trí đăng nhập khi demo cục bộ. Mặc định **tắt**. thu hẹp rủi ro: kể cả khi bật, header chỉ được tin khi kết nối TCP
đến từ `TRUSTED_PROXIES` (mặc định `127.0.0.1,::1`), đọc từ phải sang trái (phần tử do proxy nối vào, không phải phần client tự khai),
phần tử không phải IP hợp lệ thì bỏ: máy khác trong mạng không tự khai IP nguồn được nữa, xem `backend/app/utils/network.py`.

### `POST /login` (mở rộng)

Request:
```json
{ "username": "user007", "password": "matkhau123" }
```

Response 200 (thành công: thêm 4 field mới, luôn có mặt với giá trị "không có gì đặc biệt" khi đăng nhập bình thường):
```json
{ "success": true, "message": "Đăng nhập thành công.", "step_up_required": false, "challenge_id": null, "challenge_token": null,
  "demo_otp_code": null, "otp_sent_to": null, "otp_delivery_failed": false, "resend_after_seconds": null, "locked": false }
```

Response 401 (sai mật khẩu **hoặc** tài khoản không tồn tại: dùng chung một thông báo để tránh lộ thông tin user có tồn tại hay không):
```json
{ "success": false, "message": "Sai tên đăng nhập hoặc mật khẩu." }
```

Response 200, `step_up_required=true` (mật khẩu đúng nhưng hybrid risk engine đề xuất xác thực thêm cho chính lần thử này; vẫn HTTP 200 vì mật khẩu đã được xác nhận đúng, chỉ chưa đủ để hoàn tất):
```json
{ "success": false, "message": "Mã xác thực đã được gửi đến email ng***a@gmail.com.", "step_up_required": true, "challenge_id": 42,
  "challenge_token": "<64 ký tự hex>", "demo_otp_code": null, "otp_sent_to": "ng***a@gmail.com", "otp_delivery_failed": false,
  "resend_after_seconds": 60, "locked": false }
```
Mã OTP gửi qua email (`OTP_DELIVERY_MODE=smtp`, xem [`otp-email.md`](otp-email.md)), không bao giờ có trong response. `demo_otp_code`
chỉ có ở chế độ `mock` (kiểm thử, cấm ở production). Gửi email thất bại: `otp_delivery_failed=true`, vẫn phải OTP (gửi lại mã sau).
Gọi `POST /login/verify-otp` với `challenge_id` + `challenge_token` + mã để hoàn tất. Mỗi tài khoản tối đa 5 mã / 15 phút (tính cả
đăng nhập lại và gửi lại); vượt mức: HTTP 429, không phát mã mới.

Response 423 (tài khoản hoặc IP nguồn đang bị khoá tạm; từ chối NGAY từ trước khi xác thực mật khẩu nếu bị chặn từ trước, hoặc sau khi chấm điểm nếu mật khẩu đúng nhưng hành động là `lock`):
```json
{ "success": false, "message": "Tài khoản hoặc nguồn đăng nhập đang tạm khoá do hoạt động bất thường. Thử lại sau.", "locked": true }
```

Giả định: hệ thống không trả JWT/session cho tài khoản web app mẫu ở bước này, mục tiêu của web app mẫu là sinh dữ liệu đăng nhập cho detection engine, không phải xây một hệ thống auth đầy đủ. Nếu tài liệu gốc yêu cầu khác, cập nhật lại.

**Đánh đổi độ trễ:** để biết được có cần trả `step_up_required`/`locked` hay không, một lần thử đúng mật khẩu giờ phải chờ đồng bộ kết quả chấm điểm (`await`) thay vì chạy nền như trước (nhiệm vụ 5.2 nguyên bản), đo được thêm ~140ms ở trung vị so với đường sai mật khẩu (không đổi, vẫn chạy nền). Chi tiết: [`automated-response.md`](automated-response.md).

### `POST /login/verify-otp`

Mỗi lần gửi thất bại vào một mã chưa dùng (sai mã, mã đã hết lượt, mã hết hạn) ghi audit `verify_otp_failed` và bộ đếm của luật
`otp_guessing` (≥ 10 lần/24 giờ → lần đăng nhập kế tiếp bị khoá). Tương tự, mỗi lần `POST /login` trả 423 vì đang bị khoá được đếm cho
luật `blocked_retry` (xác thực thêm ở lần thử đầu tiên sau khi khoá hết hạn). Response không đổi.

Request (`challenge_token` lấy từ response `POST /login`/`resend-otp`; sai token thì thất bại và không tính vào lượt đoán):
```json
{ "challenge_id": 42, "challenge_token": "<64 ký tự hex>", "code": "042857" }
```

Response 200 (đúng mã):
```json
{ "success": true, "message": "Đăng nhập thành công.", "step_up_required": false, "challenge_id": null, "demo_otp_code": null, "locked": false }
```

Response 200, thất bại (sai mã **hoặc** `challenge_id` không tồn tại **hoặc** đã hết hạn (5 phút) **hoặc** đã xác thực thành công trước đó **hoặc** đã sai quá 5 lần, dùng chung một thông báo cho mọi lý do, cùng triết lý mục 3 ở trên):
```json
{ "success": false, "message": "Mã xác thực không đúng hoặc đã hết hạn.", "step_up_required": false, "challenge_id": null, "demo_otp_code": null, "locked": false }
```

### `POST /login/resend-otp`

Request `{ "challenge_id": 42, "challenge_token": "..." }` (không nhận trường nào khác; địa chỉ nhận do máy chủ quyết định). Phát mã mới
(mã cũ hết hiệu lực), trả response giống `POST /login` bước `step_up` với `challenge_id`/`challenge_token` MỚI. HTTP 429 kèm
`resend_after_seconds` khi chưa đủ 60 giây từ lần gửi trước hoặc đã đủ 5 mã / 15 phút. Phiên đã xác thực, hết lượt đoán, quá 30 phút,
hoặc đã có lần đăng nhập mới hơn: `success=false`, "Phiên xác thực không còn hiệu lực. Vui lòng đăng nhập lại."

### `GET /blocklist` / `DELETE /blocklist/{id}` (admin, JWT bắt buộc)

`GET /blocklist?active_only=true&page=1&page_size=20` → `{"items": [{"id", "kind", "value", "reason", "added_by", "expires_at", "created_at"}], "total", "page", "page_size"}`, `active_only=false` để xem cả mục đã hết hạn (lịch sử).

`DELETE /blocklist/{id}` → `204 No Content` khi thành công, `404` nếu không thấy, ghi một hàng `audit_log` (`action="unlock"`, `detail` giữ lại toàn bộ thông tin mục chặn) trước khi xoá hàng, rồi vô hiệu cache blocklist (15s TTL) ngay lập tức thay vì đợi hết hạn.

## 4. Quy ước đặt tên DB (mục 7 tài liệu chính, áp dụng tạm, chờ đối chiếu)

- Tên bảng: số nhiều, `snake_case`, `users`, `login_events`, `user_baseline`, `known_devices`, `known_locations`, `alerts`.
- Khóa chính: luôn là cột `id` (integer, auto-increment), trừ `user_baseline` dùng `user_id` làm khóa chính (quan hệ 1-1 với `users`).
- Khóa ngoại: `<tên_bảng_số_ít>_id`, ví dụ `user_id`, `login_event_id`.
- Timestamp: luôn `_at`, `created_at`, `updated_at`, `first_seen_at`, `last_seen_at`, `resolved_at`.
- Boolean: tiền tố ngầm định qua tên, `success`, `is_synthetic`, `resolved`.

Chi tiết từng bảng, xem [`docs/db-schema.md`](db-schema.md).

## 5. Ngưỡng phát hiện đã có sẵn trong checklist (dùng trực tiếp, không phải giả định)

Lấy nguyên văn từ `Ke_hoach_trien_khai_chi_tiet_va_checklist.docx`:

- Risk score: **< 40 bình thường**, **40-70 trung bình**, **> 70 cao** (mục 4.2).
- Trọng số gợi ý: lệch giờ đăng nhập +20, IP lạ +30, fail liên tiếp +40, đăng nhập thành công ngay sau chuỗi fail +50 (mục 4.2, sẽ tinh chỉnh).
- Impossible travel: ngưỡng tốc độ **~900 km/h** (mục 3.3).
- Chế độ học (learning mode): áp dụng khi user có **< 10 lần đăng nhập** hoặc **chưa đủ 7 ngày** kể từ lần đăng nhập đầu tiên (mục 4.1).
- Tỷ lệ dữ liệu giả lập: **80-90% bình thường**, còn lại là ca bất thường có nhãn (mục 3.5 / mục 11).

## 6. Giả định cần đối chiếu với tài liệu "Kế hoạch đồ án" khi có

Các con số dưới đây **không** có trong yêu cầu ban đầu, nhóm tự chọn -
cập nhật ngay khi có tài liệu gốc (mục 4, mục 9):

- Ngưỡng brute force: **5 lần fail liên tiếp trong 5 phút, cùng một tài khoản**.
- Ngưỡng credential stuffing: **10 lần fail trong 5 phút, cùng một IP, ≥ 5 username khác nhau**.
- Cửa sổ sliding window Redis: TTL 5 phút cho cả 2 key `fail:{user_id}` và `fail_ip:{ip}`.
- JWT admin hết hạn sau **60 phút**.
