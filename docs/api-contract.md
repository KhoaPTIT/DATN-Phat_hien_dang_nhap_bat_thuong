# API

Tài liệu mô tả các endpoint của backend, định dạng request/response và cách xác thực. Schema Pydantic tương ứng nằm trong
`backend/app/schemas.py`; kiến trúc tổng thể xem [`architecture.md`](architecture.md).

## 1. Thành phần sử dụng API

- Web app mẫu (React) và các script trong `attack-sim/` gọi `POST /login` cùng hai endpoint OTP. Đây là đối tượng được giám sát: nơi người
  dùng cuối đăng nhập và cũng là mục tiêu của các kịch bản tấn công (dò mật khẩu, nhồi thông tin đăng nhập...).
- Dashboard quản trị (React) gọi các API quản trị và nhận cảnh báo qua WebSocket. Chỉ quản trị viên đăng nhập được, bằng JWT riêng, tách
  khỏi tài khoản của web app mẫu.
- Backend là một service FastAPI duy nhất, gồm API đăng nhập, API quản trị, bộ phát hiện và WebSocket; hệ thống không tách thành
  microservice.

## 2. Quy ước chung

- Định dạng JSON, tên trường theo `snake_case`.
- Thời gian theo ISO 8601, UTC, có hậu tố `Z`, ví dụ `"2026-09-14T10:23:00Z"`. Backend lưu và trả về UTC; frontend tự đổi sang giờ địa
  phương khi hiển thị.
- Lỗi theo mặc định của FastAPI: `{"detail": "<thông báo>"}`, mã HTTP phản ánh đúng loại lỗi (400/401/403/404/409/422/429/500).
- Phân trang: tham số `page` (bắt đầu từ 1) và `page_size` (mặc định 20, tối đa 100). Response có dạng
  `{"items": [...], "total": N, "page": N, "page_size": N}`.
- Xác thực gồm hai hệ thống tách biệt:
  - Tài khoản web app mẫu (bảng `users`): không có quyền quản trị, không gọi được API quản trị. `POST /login` không cấp JWT hay phiên cho
    tài khoản này, vì vai trò của web app mẫu là sinh dữ liệu đăng nhập cho bộ phát hiện chứ không phải một hệ thống xác thực đầy đủ.
  - Tài khoản quản trị (bảng `admins`): đăng nhập qua `POST /admin/login`, nhận JWT (hết hạn sau 60 phút, `jwt_expire_minutes`), dùng cho
    mọi route quản trị và WebSocket.

## 3. Endpoint

| Endpoint | Xác thực | Mô tả |
|---|---|---|
| `GET /health` | Không | Kiểm tra service và kết nối cơ sở dữ liệu |
| `POST /login` | Không | Đăng nhập web app mẫu, ghi `login_events`, chấm điểm rủi ro |
| `POST /login/verify-otp` | Không | Xác thực mã OTP khi `POST /login` trả `step_up_required=true` (`{challenge_id, challenge_token, code}`) |
| `POST /login/resend-otp` | Không | Gửi lại mã OTP cho phiên đang chờ (`{challenge_id, challenge_token}`), có giới hạn tần suất |
| `POST /login/session` | Phiên người dùng | Kiểm tra phiên người dùng còn hiệu lực (`{session_token}`), trả 401 nếu sai, hết hạn hoặc đã đăng xuất |
| `POST /logout` | Phiên người dùng | Đăng xuất người dùng: thu hồi phiên phía máy chủ (`{session_token}`), luôn trả 200 |
| `POST /admin/login` | Không | Đăng nhập quản trị, trả JWT. Từ 10 lần sai/15 phút từ một IP hoặc 5 lần sai/15 phút vào một tên (IP quen và IP lạ đếm riêng) thì trả 429 kèm `Retry-After` (giây); mọi lần thử được ghi vào `audit_log` |
| `GET /admin/login-attempts` | JWT | Các lần đăng nhập quản trị gần nhất (`?limit=`, mặc định 50, tối đa 200): thời điểm, kết quả `success`\|`failed`\|`rejected`, tên, IP, User-Agent, IP quen hay lạ, phạm vi bị từ chối |
| `GET /login-events` | JWT | Danh sách log, phân trang và lọc theo `username`, `success`, `is_synthetic`, `action` (`allow`\|`alert`\|`step_up`\|`lock`). Mỗi lần thử có một điểm (`hybrid_risk_score`) và một hành động (`hybrid_action`); response kèm `action_bands` (ngưỡng đang dùng) |
| `GET /dashboard/overview` | JWT | Số liệu nhanh trong cửa sổ `?minutes=` (5-10080, mặc định 60): số lần thử theo hành động (lịch sử giả lập nạp sẵn đếm riêng ở `synthetic_history`), số lần sai, số lần bị từ chối ngay ở cổng vì đang khoá (đếm từ `audit_log`), số mục đang khoá theo loại; tối đa 500 lần thử gần nhất (thời điểm, tên, IP, điểm, hành động, thành phố, toạ độ) cho biểu đồ và bản đồ; kèm `action_bands` |
| `GET /alerts` | JWT | Danh sách cảnh báo, phân trang, mặc định sắp theo độ ưu tiên (`?sort=priority`\|`recent`); lọc theo `attack_family`, `rule_id`, `campaign_id`, `status`. Mỗi cảnh báo là một sự cố; `explanation` liệt kê mọi bằng chứng |
| `POST /alerts/{id}/feedback` | JWT | Phản hồi "Đúng"/"Báo nhầm" (`{correct, note?}`), ghi `alerts.status`, `feedback` và `audit_log`. Ngưỡng thích nghi được tính lại định kỳ, không tính ngay lúc gọi |
| `GET /campaigns` | JWT | Danh sách chiến dịch (nhiều tài khoản chung hạ tầng), phân trang, lọc theo `status` |
| `GET /campaigns/{id}` | JWT | Chi tiết một chiến dịch: dòng thời gian, tài khoản bị nhắm, đồ thị liên kết user-IP-ASN-thiết bị |
| `GET /blocklist` | JWT | Danh sách khoá tạm/chặn (`?active_only=`, mặc định `true`), phân trang |
| `POST /blocklist` | JWT | Quản trị viên chặn thủ công một nguồn (mục 3.5) |
| `DELETE /blocklist/{id}` | JWT | Mở khoá trước hạn: ghi `audit_log`, xoá hàng, vô hiệu bộ nhớ đệm danh sách chặn (15 giây) ngay lập tức |
| `GET /rules` | JWT | Danh sách mọi luật kèm trạng thái hiệu lực (mặc định của sổ đăng ký ghép với ghi đè, nếu có) |
| `PUT /rules/{id}` | JWT | Bật/tắt và chỉnh tham số một luật (`{mode?, params?}`). Chỉ trường có mặt mới đổi; `params` ghi đè toàn bộ bộ tham số chứ không gộp từng khoá với ghi đè cũ, nên tham số không gửi sẽ quay về mặc định |
| `DELETE /rules/{id}` | JWT | Khôi phục mặc định của sổ đăng ký (xoá ghi đè) |
| `GET /model-health` | JWT | Phiên bản mô hình đã đăng ký và độ trôi (PSI) của chính hệ thống: 300 lần thử đầu so với 300 lần gần nhất, theo từng đặc trưng và theo điểm `hybrid_cp2`; khoảng cách từ tập huấn luyện RBA tới hệ thống (`rba_gap_*`) và độ lệch miền đang dùng / ước lượng từ log thật (`domain_shift`). Kết quả được lưu đệm 10 phút, `?refresh=true` để tính lại. Endpoint này không có trang giao diện |
| `GET /users/{id}/profile` | JWT | Hồ sơ tài khoản: dòng thời gian (50 lần gần nhất), cảnh báo (20 gần nhất), thiết bị và quốc gia quen, ngưỡng rủi ro riêng; `action_bands` là ngưỡng đang áp cho tài khoản này (ngưỡng nhóm cộng phần nới riêng). Không phân trang; xem đầy đủ qua `GET /login-events?username=` và `GET /alerts` |
| `WS /ws/alerts` | JWT | Đẩy cảnh báo thời gian thực. JWT gửi khi bắt tay qua header `Sec-WebSocket-Protocol: bearer, <jwt>` (trình duyệt: `new WebSocket(url, ["bearer", token])`; máy chủ chọn lại subprotocol `bearer`). Không nhận `?token=` |

Token WebSocket không nằm trong URL vì uvicorn ghi nguyên văn URL vào access log. API `WebSocket` của trình duyệt không đặt được header
tuỳ ý nhưng đặt được danh sách subprotocol, nên token được gửi ở đó. Chi tiết: [`security-review.md`](security-review.md).

IP nguồn và `TRUST_FORWARDED_FOR`: khi biến môi trường `TRUST_FORWARDED_FOR=true`, `POST /login` đọc IP nguồn từ header
`X-Forwarded-For` thay vì IP của kết nối TCP. Tuỳ chọn này chỉ dùng để script `attack-sim/impossible_travel.py` giả lập vị trí khi demo
cục bộ và mặc định tắt. Kể cả khi bật, header chỉ được tin khi kết nối TCP đến từ `TRUSTED_PROXIES` (mặc định `127.0.0.1,::1`), được đọc
từ phải sang trái (phần do proxy nối thêm, không phải phần client tự khai), và phần tử không phải IP hợp lệ bị bỏ qua
(`backend/app/utils/network.py`).

### 3.1. `POST /login`

Request:

```json
{ "username": "user007", "password": "matkhau123" }
```

Response 200, đăng nhập thành công. Các trường liên quan tới OTP và khoá luôn có mặt, mang giá trị mặc định khi đăng nhập bình thường:

```json
{ "success": true, "message": "Đăng nhập thành công.", "step_up_required": false, "challenge_id": null, "challenge_token": null,
  "demo_otp_code": null, "otp_sent_to": null, "otp_delivery_failed": false, "resend_after_seconds": null, "locked": false }
```

Response 401, sai mật khẩu hoặc tài khoản không tồn tại. Hai trường hợp dùng chung một thông báo để không lộ việc tài khoản có tồn tại
hay không:

```json
{ "success": false, "message": "Sai tên đăng nhập hoặc mật khẩu." }
```

Response 200 với `step_up_required=true`: mật khẩu đúng nhưng bộ chấm điểm yêu cầu xác thực thêm cho lần thử này. Mã HTTP vẫn là 200 vì
mật khẩu đã đúng, chỉ chưa đủ để hoàn tất đăng nhập.

```json
{ "success": false, "message": "Mã xác thực đã được gửi đến email ex***e@gmail.com.", "step_up_required": true, "challenge_id": 42,
  "challenge_token": "<64 ký tự hex>", "demo_otp_code": null, "otp_sent_to": "ex***e@gmail.com", "otp_delivery_failed": false,
  "resend_after_seconds": 60, "locked": false }
```

Mã OTP gửi qua email (`OTP_DELIVERY_MODE=smtp`, xem [`otp-email.md`](otp-email.md)) và không bao giờ có trong response. `demo_otp_code`
chỉ có giá trị ở chế độ `mock` (dùng cho kiểm thử, bị cấm ở production). Nếu gửi email thất bại, `otp_delivery_failed=true` và người
dùng vẫn phải nhập OTP (gửi lại mã sau). Gọi `POST /login/verify-otp` với `challenge_id`, `challenge_token` và mã để hoàn tất. Mỗi tài
khoản được tối đa 5 mã trong 15 phút (tính cả đăng nhập lại và gửi lại); vượt mức thì trả HTTP 429 và không phát mã mới.

Response 423, tài khoản hoặc IP nguồn đang bị khoá tạm. Lần thử bị từ chối ngay trước khi kiểm tra mật khẩu nếu nguồn đã bị chặn từ trước,
hoặc sau khi chấm điểm nếu mật khẩu đúng nhưng hành động là `lock`:

```json
{ "success": false, "message": "Tài khoản hoặc nguồn đăng nhập đang tạm khoá do hoạt động bất thường. Thử lại sau.", "locked": true }
```

Để trả được `step_up_required` hoặc `locked`, lần thử đúng mật khẩu phải chờ kết quả chấm điểm thay vì để pipeline chạy nền; đường sai mật
khẩu vẫn chạy nền. Độ trễ thêm đo được khoảng 140 ms ở trung vị ([`automated-response.md`](automated-response.md)).

### 3.2. `POST /login/verify-otp`

Request (`challenge_token` lấy từ response của `POST /login` hoặc `resend-otp`; sai token thì thất bại và không tính vào lượt đoán):

```json
{ "challenge_id": 42, "challenge_token": "<64 ký tự hex>", "code": "042857" }
```

Response 200, đúng mã:

```json
{ "success": true, "message": "Đăng nhập thành công.", "step_up_required": false, "challenge_id": null, "demo_otp_code": null, "locked": false }
```

Response 200, thất bại. Sai mã, `challenge_id` không tồn tại, mã đã hết hạn (5 phút), đã xác thực thành công trước đó hoặc đã sai quá 5
lần đều dùng chung một thông báo:

```json
{ "success": false, "message": "Mã xác thực không đúng hoặc đã hết hạn.", "step_up_required": false, "challenge_id": null, "demo_otp_code": null, "locked": false }
```

Mỗi lần thất bại với một mã chưa dùng (sai mã, hết lượt, hết hạn) được ghi audit `verify_otp_failed` và tính vào bộ đếm của luật
`otp_guessing` (từ 10 lần/24 giờ thì lần đăng nhập kế tiếp bị khoá). Tương tự, mỗi lần `POST /login` trả 423 vì đang bị khoá được tính cho
luật `blocked_retry` (yêu cầu xác thực thêm ở lần thử đầu tiên sau khi hết khoá).

### 3.3. `POST /login/resend-otp`

Request `{ "challenge_id": 42, "challenge_token": "..." }`; không nhận trường nào khác, địa chỉ nhận do máy chủ quyết định. Endpoint phát
mã mới (mã cũ hết hiệu lực) và trả response giống bước `step_up` của `POST /login` với `challenge_id` và `challenge_token` mới. Trả HTTP 429
kèm `resend_after_seconds` khi chưa đủ 60 giây từ lần gửi trước hoặc đã đủ 5 mã trong 15 phút. Nếu phiên đã xác thực, đã hết lượt đoán,
quá 30 phút hoặc đã có lần đăng nhập mới hơn, response có `success=false` và thông báo "Phiên xác thực không còn hiệu lực. Vui lòng đăng
nhập lại."

### 3.4. Phiên người dùng: `POST /login/session` và `POST /logout`

Khi đăng nhập hoàn tất, trực tiếp ở `POST /login` hoặc sau `POST /login/verify-otp`, response có thêm `session_token`: JWT `role="user"`
gắn với `login_event_id` của lần đăng nhập đó, hạn dùng `JWT_EXPIRE_MINUTES`. Lần thử đang chờ OTP, sai mật khẩu hoặc bị khoá có
`session_token = null`. Token gửi trong thân JSON vì `public_gateway` không chuyển header `Authorization`.

`POST /login/session` nhận `{ "session_token": "..." }`, trả `{ "success": true, "message": "Phiên đăng nhập còn hiệu lực.", "username": "user001" }`
hoặc 401 nếu token sai chữ ký, hết hạn, không phải phiên người dùng hoặc đã đăng xuất.

`POST /logout` nhận cùng request, luôn trả `{ "success": true, "message": "Đã đăng xuất.", "username": null }`. Với phiên còn hiệu lực,
endpoint ghi một dòng `audit_log` (`action="user_logout"`, `target_type="login_event"`); từ đó `POST /login/session` từ chối token này,
kể cả sau khi khởi động lại backend. Đăng xuất không chạy pipeline phát hiện, không ghi `login_events` và không đổi bộ đếm, baseline,
blocklist hay cảnh báo. JWT người dùng không dùng được cho API quản trị và JWT quản trị không được coi là phiên người dùng.

### 3.5. Danh sách chặn (`/blocklist`)

`GET /blocklist?active_only=true&page=1&page_size=20` trả
`{"items": [{"id", "kind", "value", "reason", "added_by", "expires_at", "created_at"}], "total", "page", "page_size"}`; dùng
`active_only=false` để xem cả mục đã hết hạn.

`POST /blocklist` nhận `{"kind", "value", "reason?", "duration_minutes?"}` với `kind` là `ip`, `cidr`, `asn` hoặc `username`;
`duration_minutes` (1-525.600) bỏ trống nghĩa là chặn đến khi mở khoá. Giá trị được chuẩn hoá giống cách cổng chặn và luật đọc; giá trị
không hợp lệ hoặc dải CIDR rộng hơn /8 (IPv4) hay /16 (IPv6) trả 422; nguồn đang bị chặn trả 409. Thành công trả 201 và ghi `audit_log`
(`action="manual_block"`).

`DELETE /blocklist/{id}` trả `204 No Content` khi thành công, `404` nếu không tìm thấy. Trước khi xoá hàng, endpoint ghi một hàng
`audit_log` (`action="unlock"`, `detail` giữ toàn bộ thông tin mục chặn), sau đó vô hiệu bộ nhớ đệm danh sách chặn ngay thay vì chờ hết
hạn.

## 4. Quy ước đặt tên cơ sở dữ liệu

- Tên bảng ở dạng số nhiều, `snake_case`: `users`, `login_events`, `known_devices`, `known_locations`, `alerts`... (riêng `user_baseline`
  giữ dạng số ít).
- Khoá chính luôn là cột `id` (integer, tự tăng), trừ `user_baseline` dùng `user_id` làm khoá chính (quan hệ 1-1 với `users`).
- Khoá ngoại: `<tên_bảng_số_ít>_id`, ví dụ `user_id`, `login_event_id`.
- Cột thời gian kết thúc bằng `_at`: `created_at`, `updated_at`, `first_seen_at`, `last_seen_at`, `resolved_at`.
- Cột boolean đặt tên thể hiện nghĩa: `success`, `is_synthetic`, `resolved`.

Chi tiết từng bảng: [`db-schema.md`](db-schema.md).

## 5. Ngưỡng theo kế hoạch ban đầu

Các ngưỡng dưới đây lấy từ kế hoạch triển khai của đồ án và được dùng cho phiên bản đầu của hệ thống (bộ chấm điểm cộng trọng số, mô
phỏng trong `backend/ml/tier2_baseline.py`). Bộ chấm điểm này đã được thay bằng cách gộp điểm ở [`architecture.md`](architecture.md) mục 4;
các con số được giữ lại để đối chiếu.

- Điểm rủi ro: dưới 40 là bình thường, 40-70 trung bình, trên 70 cao.
- Trọng số gợi ý: lệch giờ đăng nhập +20, IP lạ +30, sai liên tiếp +40, đăng nhập thành công ngay sau chuỗi sai +50.
- Di chuyển bất khả thi: ngưỡng tốc độ khoảng 900 km/h.
- Chế độ học: áp dụng khi tài khoản có dưới 10 lần đăng nhập hoặc chưa đủ 7 ngày kể từ lần đăng nhập đầu tiên.
- Tỉ lệ dữ liệu giả lập: 80-90% bình thường, phần còn lại là ca bất thường có nhãn.

## 6. Ngưỡng tự chọn ban đầu của các luật đếm

Kế hoạch triển khai không quy định các giá trị sau, nhóm tự chọn khi xây dựng phiên bản đầu. Chúng chưa được đối chiếu với dữ liệu thật;
giá trị mặc định và giới hạn hiện hành của từng luật nằm trong [`rule-catalog.md`](rule-catalog.md).

- Dò mật khẩu (`brute_force`): 5 lần sai trong 5 phút vào cùng một tài khoản. Giá trị mặc định hiện hành vẫn là 5 lần / 300 giây.
- Nhồi thông tin đăng nhập (`credential_stuffing`): 10 lần sai trong 5 phút từ cùng một IP, với ít nhất 5 tên đăng nhập khác nhau. Giá
  trị mặc định hiện hành vẫn là 10 lần / 5 tên / 300 giây.
- Cửa sổ trượt trên Redis: ở phiên bản đầu là TTL 5 phút cho hai khoá `fail:{user_id}` và `fail_ip:{ip}`. Rule engine hiện hành dùng bộ
  khoá mô tả ở [`architecture.md`](architecture.md) mục 1, giữ 24 giờ.
- JWT quản trị hết hạn sau 60 phút.
