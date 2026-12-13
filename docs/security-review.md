# Rà soát bảo mật và dữ liệu cá nhân

Một hệ thống phát hiện đăng nhập bất thường cũng phải tự bảo vệ cổng quản trị của chính nó. Phạm vi rà soát gồm toàn bộ backend (mọi
router, cấu hình, JWT, CORS, cách lấy IP nguồn), frontend (lưu token, WebSocket, xử lý phiên), `docker-compose.yml` và lịch sử Git. Mã nguồn
được rà thủ công từng tệp; lịch sử Git được quét tìm khoá bí mật (`.env`, khoá MaxMind, khoá riêng, khoá AWS) và không phát hiện khoá nào
bị commit. Chưa chạy công cụ quét lỗ hổng thư viện (`pip-audit`, `npm audit`) vì các công cụ này cần gửi danh sách thư viện ra dịch vụ
bên ngoài.

## 1. Phát hiện và cách xử lý

| # | Mức | Phát hiện | Xử lý |
|---|---|---|---|
| S1 | Cao | `POST /admin/login` cho thử không giới hạn, không ghi vết, không có cơ chế theo dõi | Đã sửa: giới hạn theo IP và theo tài khoản, khoá tạm, ghi vết mọi lần thử, bảng "Đăng nhập quản trị gần đây" trên dashboard (mục 2) |
| S2 | Cao | Khoá ký JWT mặc định là chuỗi mẫu công khai trong mã nguồn và `.env.example`; cấu hình nào giữ nguyên chuỗi này thì ai đọc repo cũng ký được token quản trị hợp lệ | Đã sửa: khoá mẫu hoặc khoá ngắn hơn 32 byte khiến `APP_ENV=production` từ chối khởi động; môi trường khác dùng khoá ngẫu nhiên riêng cho tiến trình (phải đăng nhập lại sau mỗi lần khởi động) và in cảnh báo (`app/config.py`) |
| S3 | Trung bình | `/login` và `/admin/login` không chạy bcrypt khi tên không tồn tại, nên trả lời trong vài ms thay vì khoảng 230 ms; thời gian phản hồi làm lộ tài khoản nào có thật dù thông báo lỗi giống nhau | Đã sửa: so với một hash giả cùng độ khó (`check_password`). Đo được: trung vị 212,9 ms (tài khoản có thật, sai mật khẩu) so với 209,2 ms (không tồn tại) |
| S4 | Trung bình | Token quản trị gửi qua `?token=` của WebSocket, uvicorn ghi nguyên văn URL vào access log; token dùng được cho mọi route quản trị trong 60 phút | Đã sửa: token đi trong header `Sec-WebSocket-Protocol: bearer, <jwt>`, không nhận `?token=`. Kiểm tra trên log: dòng log chỉ còn `"WebSocket /ws/alerts" [accepted]` |
| S5 | Trung bình | Khi bật `TRUST_FORWARDED_FOR`, mọi máy kết nối được đều tự khai được IP nguồn; hệ thống lấy phần tử đầu của `X-Forwarded-For` (phần client tự viết), nên kể cả đứng sau reverse proxy vẫn giả được IP và né mọi luật theo IP | Đã sửa: chỉ tin header khi kết nối đến từ `TRUSTED_PROXIES` (mặc định `127.0.0.1,::1`), đọc từ phải sang trái và bỏ qua proxy tin cậy; phần tử không phải IP hợp lệ thì dùng IP TCP (`app/utils/network.py`) |
| S6 | Trung bình | PostgreSQL và Redis mở cổng trên mọi giao diện mạng (`0.0.0.0:5432`, `0.0.0.0:6379`); Redis không có mật khẩu, máy khác cùng mạng xoá được bộ đếm của rule engine | Đã sửa trong `docker-compose.yml` (chỉ `127.0.0.1`). Có hiệu lực khi tạo lại container bằng `docker compose up -d` (dữ liệu giữ nguyên) |
| S7 | Thấp | CORS bật `allow_credentials` và cho mọi phương thức/header | Đã sửa: hệ thống không dùng cookie nên tắt `allow_credentials`; chỉ cho `GET/POST/PUT/DELETE`, header `Authorization`, `Content-Type` |
| S8 | Thấp | Mật khẩu không giới hạn độ dài (bcrypt chỉ dùng 72 byte đầu nhưng phần còn lại vẫn phải nhận và xử lý) | Đã sửa: tối đa 128 ký tự, vượt thì trả 422 |
| S9 | Thấp | JWT không bắt buộc có `exp`, một token ký đúng mà thiếu hạn dùng sẽ dùng được mãi | Đã sửa: bắt buộc `exp`, `iat`, `sub` |
| S10 | Thấp | Ở phiên bản lúc rà soát, mã OTP demo được trả thẳng trong response, nên người có mật khẩu tự nhận được mã và bước xác thực thêm không chặn được ai | Đã thay: mã OTP gửi qua email ([`otp-email.md`](otp-email.md)); chế độ `mock` (mã trong response) chỉ dùng cho kiểm thử và bị từ chối khi `APP_ENV=production` |
| S11 | Thấp | Token hết hạn thì dashboard chỉ báo lỗi tải, không có nút đăng xuất | Đã sửa: gặp 401 thì xoá token và quay về trang đăng nhập quản trị; thêm nút "Đăng xuất" |

Các rủi ro được chấp nhận trong phạm vi đồ án:

- Token lưu trong `localStorage`, một lỗ hổng XSS sẽ đọc được. Giảm thiểu: React tự thoát ký tự khi hiển thị, mã không dùng
  `dangerouslySetInnerHTML`, không nạp script bên thứ ba. Chuyển sang cookie `HttpOnly` thì phải thêm chống CSRF.
- Không thu hồi token phía máy chủ: đăng xuất chỉ xoá token ở trình duyệt; đổi mật khẩu hoặc xoá tài khoản quản trị không vô hiệu token
  cũ, rủi ro được giới hạn bằng hạn dùng 60 phút.
- Quản trị viên chưa có xác thực hai lớp và chỉ có một vai trò quản trị (không phân quyền chi tiết).
- Không có HTTPS khi chạy trong môi trường phát triển (`http://localhost`); triển khai thật phải đặt sau reverse proxy có TLS.
- Mỗi lần đăng nhập quản trị bị từ chối vẫn ghi một dòng audit; chống tấn công dồn dập về số lượng là việc của reverse proxy hoặc WAF.
- `/login/verify-otp` không gắn với phiên đăng nhập: cần đúng `challenge_token` và mã OTP; mỗi mã tối đa 5 lần sai, luật
  `otp_guessing` khoá tài khoản khi đoán nhiều mã.
- Phiên người dùng là JWT `role="user"` cấp khi đăng nhập hoàn tất; `POST /logout` thu hồi phiên phía máy chủ qua `audit_log`. Nếu mất
  kết nối đúng lúc đăng xuất, trình duyệt vẫn xoá phiên nhưng máy chủ chỉ hết hiệu lực khi token hết hạn.
- Mật khẩu cơ sở dữ liệu mẫu trong `.env.example` và `docker-compose.yml` chỉ dành cho môi trường phát triển.

## 2. Bảo vệ cổng quản trị (`app/admin_guard.py`)

| Lớp | Quy tắc | Lý do |
|---|---|---|
| Theo IP | Từ 10 lần sai trong 15 phút từ một IP (với mọi tên) thì IP đó nhận 429 kèm `Retry-After` | Chặn một máy rải mật khẩu qua nhiều tên |
| Theo tài khoản | Từ 5 lần sai trong 15 phút vào một tên thì tên đó nhận 429; IP quen và IP lạ được đếm riêng | Khoá thông minh: IP quen là IP đã đăng nhập quản trị thành công bằng tên đó trong 90 ngày. Kẻ tấn công từ IP lạ chỉ khoá được cửa của IP lạ, quản trị viên ở máy quen vẫn vào được, nên cơ chế khoá không bị biến thành công cụ chặn chính quản trị viên |
| Ghi vết | Mọi lần thử (thành công, sai, bị từ chối) được ghi vào `audit_log` kèm IP, User-Agent, IP quen hay lạ | Quản trị viên xem trên dashboard; đây cũng là nguồn dữ liệu để đếm, không cần bảng mới hay Redis |

Một số chi tiết cài đặt:

- Lần thử bị từ chối không chạy bcrypt (kiểm tra trước khi băm) và không được tính là lần sai, nên thử tiếp không kéo dài khoá mãi; khoá
  tự hết khi các lần sai cũ ra khỏi cửa sổ 15 phút. Đăng nhập đúng xoá bộ đếm của cửa tương ứng.
- Request song song không vượt được giới hạn: dòng của lần thử được ghi trước (tạm coi là sai) rồi mới đếm, bcrypt chạy sau. Trong N
  request đồng thời, request có dòng thứ 6 chắc chắn đếm thấy đủ 5 lần trước và bị từ chối. Nếu đếm trước rồi mới ghi, 100 request gửi
  cùng lúc đều qua được bước đếm (bcrypt mất khoảng 230 ms).
- Cổng quản trị không đi qua bộ phát hiện và không dùng danh sách chặn (`blocklist`) của bộ phát hiện. Bộ phát hiện học hành vi của người
  dùng web app (bảng `users`, lịch sử dài), còn quản trị viên ít và nằm ở bảng riêng; ngoài ra script tấn công demo chạy cùng máy
  (127.0.0.1) với quản trị viên, khoá tự động theo IP sẽ khoá luôn người cần vào để mở khoá.
- Đánh đổi: kẻ tấn công vẫn khoá được cửa của IP lạ, nên quản trị viên đăng nhập lần đầu từ máy mới trong lúc đang bị tấn công phải chờ
  15 phút.

### Proxy công khai (`backend/public_gateway/`)

Khi mở trang đăng nhập ra Internet qua Cloudflare Tunnel, chỉ proxy này được đưa ra tunnel; backend, PostgreSQL, Redis và dashboard quản
trị vẫn chỉ nghe trên 127.0.0.1.

- Chỉ chuyển tiếp các API đăng nhập trong `ALLOWED_ROUTES`; API quản trị, WebSocket, `/docs`, `/health` trả 404. Đường dẫn phải ở dạng
  chuẩn (không có `%`, `//`, `..`) và khớp chính xác.
- IP người dùng lấy từ `CF-Connecting-IP`, chỉ khi kết nối đến từ `GATEWAY_TRUSTED_PEERS` (mặc định `127.0.0.1,::1`, nơi chạy
  cloudflared). Header IP do client tự gửi bị bỏ; `X-Forwarded-For` gửi sang backend chỉ gồm IP đó.
- Request khác nguồn phải có `Origin` thuộc `GATEWAY_ALLOWED_ORIGINS` (mục `https://*.domain` khớp đúng một nhãn con, dùng cho bản
  preview của Pages). Proxy không chuyển Cookie/Authorization; body tối đa 4 KB.
- Mã OTP demo (`demo_otp_code`, chỉ có khi backend chạy chế độ `mock`) bị gỡ khỏi response, trừ tài khoản thử nghiệm trong
  `GATEWAY_DEMO_OTP_USERS`. Mặc định danh sách này trống nên mã OTP không đi ra Internet.

## 3. Kiểm chứng

- Test tự động (`tests/test_security_mr32.py`, 16 test; cập nhật `test_admin.py`, `test_auth.py`, `test_network.py`): khoá sau 5 lần sai
  kể cả khi sau đó nhập đúng mật khẩu, không chạy bcrypt khi bị khoá, IP quen không bị khoá bởi kẻ tấn công từ IP lạ, IP quen có bộ đếm
  riêng, đăng nhập đúng xoá bộ đếm, khoá hết hạn và lần bị từ chối không kéo dài khoá, lần thử đang dở được đếm trước bcrypt, một IP rải
  nhiều tên bị chặn, tên không tồn tại vẫn chạy bcrypt (cả `/login`), mọi lần thử có vết và chỉ quản trị viên xem được, khoá JWT mẫu bị
  thay hoặc bị từ chối ở production, token thiếu `exp` bị từ chối, CORS lạ bị từ chối, OTP không trả về ở production, mật khẩu dài hơn 128
  ký tự trả 422, WebSocket nhận subprotocol và từ chối `?token=`, `X-Forwarded-For` chỉ được tin từ proxy tin cậy và đọc từ phải.
- Kiểm tra trên trình duyệt với bản sao cơ sở dữ liệu tạm (`lad_bench`, Redis db 1, xoá sau khi đo): đăng nhập quản trị vào dashboard
  "Real-time" (WebSocket qua subprotocol), log máy chủ không chứa token; sai mật khẩu 5 lần rồi nhập đúng thì giao diện báo "Đăng nhập
  quản trị sai quá nhiều lần: tạm khoá, thử lại sau khoảng 15 phút"; bảng "Đăng nhập quản trị gần đây" hiện đủ các lần thử; khởi động lại
  backend (khoá JWT tạm đổi) thì lần gọi API kế tiếp nhận 401 và tự về trang đăng nhập. Lần kiểm tra này phát hiện một lỗi của chính bản
  sửa (bộ chặn 401 bỏ qua cả `/admin/login-attempts` vì so tiền tố), đã sửa thành so khớp đúng đường dẫn.
- Script mô phỏng `scripts/automated_response_sim.py` cho kết quả giống trước (khoá và OTP), sau khi sửa thêm một lỗi có sẵn làm kịch bản
  OTP không chạy được.

## 4. Dữ liệu cá nhân

Dữ liệu hệ thống lưu:

| Dữ liệu | Nơi lưu | Mục đích | Ai xem được |
|---|---|---|---|
| Tên đăng nhập, thời điểm, thành công/thất bại | `login_events` | Phát hiện tấn công, điều tra | Quản trị viên (JWT) |
| Địa chỉ IP, ASN/nhà mạng, thành phố và quốc gia ước lượng từ IP (GeoLite2) | `login_events`, `known_locations` | Luật theo IP, vị trí lạ, di chuyển bất khả thi | Quản trị viên |
| User-Agent, dấu vân tay thiết bị | `login_events`, `known_devices` | Thiết bị lạ, công cụ tự động | Quản trị viên |
| Điểm rủi ro, cảnh báo, phản hồi của quản trị viên | `alerts`, `user_risk_profiles`, `audit_log` | Phát hiện, học từ phản hồi | Quản trị viên |
| Lần đăng nhập quản trị (IP, User-Agent) | `audit_log` | Bảo vệ cổng quản trị | Quản trị viên |

Hệ thống không lưu: mật khẩu (chỉ lưu bcrypt), mã OTP (chỉ lưu HMAC-SHA256), vị trí GPS (chỉ ước lượng cấp thành phố từ IP), nội dung
request đăng nhập (không ghi log thân request).

Cơ sở pháp lý tham khảo (đồ án không tự đưa ra kết luận pháp lý): Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15 (thông qua ngày 26/6/2025,
hiệu lực từ 01/01/2026) và Nghị định 356/2025/NĐ-CP hướng dẫn luật (hiệu lực từ 01/01/2026, thay Nghị định 13/2023/NĐ-CP). Danh mục dữ
liệu nhạy cảm của Nghị định 356 có vị trí cá nhân xác định qua dịch vụ định vị và dữ liệu theo dõi hành vi sử dụng dịch vụ trực tuyến;
nhật ký đăng nhập có IP, thiết bị và vị trí ước lượng nên được đối xử thận trọng như dữ liệu nhạy cảm. Hệ thống trong đồ án chỉ chạy trên
tài khoản giả lập (`user001`...), bộ RBA tổng hợp và log LANL đã ẩn danh, không có dữ liệu của người thật.

Nếu triển khai thật, cần bổ sung (chưa thực hiện trong đồ án):

1. Thông báo xử lý dữ liệu trên trang đăng nhập và cơ sở pháp lý (sự đồng ý hoặc trường hợp luật cho phép), hồ sơ đánh giá tác động xử lý
   dữ liệu cá nhân.
2. Thời hạn lưu giữ. Đề xuất: `login_events` 12 tháng; `known_devices`/`known_locations` tới khi tài khoản bị xoá hoặc 180 ngày không dùng;
   `alerts` và `audit_log` 1 năm (làm bằng chứng điều tra). Không thể cắt `login_events` ngắn hơn ngay được: luật `dormant_account_login`
   cần biết lần thành công cuối cách đây ít nhất 90 ngày và đặc trưng của mô hình đọc toàn bộ lịch sử tài khoản, cả hai đang tính trực tiếp
   từ `login_events` (`app/detection/login_context.py`); xoá log thô sau 90 ngày thì tài khoản ngủ đông trông như tài khoản mới. Muốn rút
   ngắn phải lưu bản tổng hợp theo tài khoản trước (lần thành công cuối, số lần, quốc gia và thiết bị quen). Hiện chưa có tác vụ xoá tự
   động; dữ liệu demo có thể sinh lại bằng script.
3. Xoá theo yêu cầu của chủ thể dữ liệu: xoá các dòng theo `user_id` trong `login_events`, `known_devices`, `known_locations`,
   `user_risk_profiles`, `otp_challenges` và che tên đăng nhập trong `alerts`/`audit_log` (giữ sự kiện, bỏ danh tính).
4. Giảm thiểu dữ liệu: cắt IP về dải /24 và bỏ User-Agent đầy đủ sau thời hạn trên nếu cần giữ thống kê lâu hơn.

## 5. Khuyến nghị khi cài đặt

- Đặt khoá JWT riêng trong `.env` thay cho khoá mẫu (nếu giữ khoá mẫu, backend tự dùng khoá tạm và phải đăng nhập quản trị lại sau mỗi lần
  khởi động): `JWT_SECRET_KEY=` cộng kết quả của `python -c "import secrets; print(secrets.token_urlsafe(48))"`.
- Với cài đặt cũ, tạo lại container để cổng PostgreSQL và Redis chỉ mở trên máy cục bộ: `docker compose up -d` (dữ liệu giữ nguyên trong
  volume).
