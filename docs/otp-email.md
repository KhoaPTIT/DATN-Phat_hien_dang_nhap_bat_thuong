# Gửi mã OTP qua Gmail SMTP

Khi hệ thống quyết định xác thực bổ sung (`step_up`) cho một lần đăng nhập đúng mật khẩu, backend gửi mã OTP 6 số qua email.
Toàn bộ việc gửi nằm ở backend (`backend/app/otp_delivery.py`); frontend, trang Cloudflare Pages và proxy công khai không xử lý SMTP.

| Chế độ (`OTP_DELIVERY_MODE`) | Hành vi |
|---|---|
| `mock` | Không gửi email; mã nằm trong `demo_otp_code` của response và log backend. Chỉ dùng cho kiểm thử tự động; với `APP_ENV=production`, backend từ chối khởi động. |
| `smtp` | Gửi email qua `smtp.gmail.com:587` với STARTTLS. Mã không xuất hiện trong response, log, audit hay giao diện. Lỗi SMTP được báo lỗi, không tự chuyển sang `mock`. |

Địa chỉ nhận là `OTP_DEMO_RECIPIENT` nếu biến này được đặt và môi trường không phải production (khi demo, mọi tài khoản gửi về một hộp
thư); ngược lại là cột `users.email` của tài khoản. Ở production, backend từ chối khởi động nếu `OTP_DEMO_RECIPIENT` có giá trị. Client
không truyền được địa chỉ nhận.

## Bảo đảm an toàn

- Mã sinh bằng `secrets` (CSPRNG); cơ sở dữ liệu chỉ lưu `HMAC-SHA256(khoá bí mật, challenge_id, mã)`, không lưu mã rõ. Khoá HMAC dẫn
  xuất từ `JWT_SECRET_KEY` nhưng tách miền với khoá ký JWT.
- Mã dùng một lần, hết hạn sau 5 phút, tối đa 5 lần nhập sai; phát mã mới (đăng nhập lại hoặc gửi lại) làm mã cũ mất hiệu lực.
- Mỗi challenge gắn với tài khoản và phiên đăng nhập qua `challenge_token` (HMAC), bắt buộc khi xác thực/gửi lại.
- Gửi lại: cách nhau tối thiểu 60 giây; mỗi tài khoản tối đa 5 mã / 15 phút (tính cả đăng nhập lại) → HTTP 429.
- Lần đăng nhập chỉ được tính là đã vào sau khi nhập đúng mã; đăng nhập lại không bỏ qua được OTP. Không có token hay phiên nào được
  cấp trước bước này.
- Gửi SMTP chạy trong threadpool với timeout từng bước (`SMTP_TIMEOUT_SECONDS`) và hạn chờ tổng gấp đôi, không chặn event loop.

## 1. Tạo Google App Password

1. Đăng nhập Gmail dùng để gửi thư, mở <https://myaccount.google.com/security>.
2. Bật Xác minh 2 bước (2-Step Verification) nếu chưa bật; App Password chỉ có khi đã bật tính năng này.
3. Mở <https://myaccount.google.com/apppasswords>, đặt tên ứng dụng (ví dụ `DATN OTP`), bấm Tạo.
4. Sao chép chuỗi 16 ký tự Google hiển thị (dạng `abcd efgh ijkl mnop`; có hay không dấu cách đều được). Chuỗi chỉ hiện một lần.

Không dùng mật khẩu Gmail thường. Muốn thu hồi: quay lại trang App Passwords và xoá mục đó.

## 2. Điền `.env` (ở thư mục gốc repo, cạnh `.env.example`)

Thêm hoặc sửa các dòng sau, giữ nguyên các dòng khác:

```env
OTP_DELIVERY_MODE=smtp
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USE_TLS=true
SMTP_TIMEOUT_SECONDS=10
SMTP_USERNAME=<gmail gửi thư>
SMTP_PASSWORD=<App Password 16 ký tự>
SMTP_FROM_EMAIL=<gmail gửi thư>
OTP_DEMO_RECIPIENT=<gmail nhận mã khi demo>
```

- Windows: `notepad .env` (chạy ở thư mục gốc repo).
- Ubuntu: `nano .env` rồi `chmod 600 .env` (chỉ chủ sở hữu đọc được).

`.env` đã nằm trong `.gitignore` nên không bị đưa lên GitHub. Backend đọc `../.env` tính từ thư mục `backend`, nên luôn khởi động backend từ
thư mục `backend` (các script `demo\start.ps1`, `deployment\public.ps1` đã làm vậy). Biến môi trường đặt sẵn trong shell sẽ thắng `.env`.

## 3. Kiểm tra gửi một email thật

```powershell
cd backend
venv\Scripts\python.exe -m scripts.send_test_otp_email      # Windows
```
```bash
cd backend && venv/bin/python -m scripts.send_test_otp_email   # Ubuntu
```

Nếu script báo "Đã gửi", mở hộp thư `OTP_DEMO_RECIPIENT` (kiểm tra cả thư mục Spam). "Gmail từ chối đăng nhập" nghĩa là sai App Password
hoặc chưa bật xác minh 2 bước. "không gửi được (TimeoutError/...)" nghĩa là mạng hoặc tường lửa chặn cổng 587.

## 4. Khởi động lại và demo

```powershell
demo\stop.ps1
demo\start.ps1
# nếu dùng trang công khai qua Cloudflare Tunnel: deployment\public.ps1 (không cần deploy lại Pages)
```

Ubuntu: dừng tiến trình uvicorn đang chạy rồi `cd backend && venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers`.

Backend báo lỗi cấu hình và dừng ngay nếu `OTP_DELIVERY_MODE=smtp` mà thiếu `SMTP_USERNAME`/`SMTP_PASSWORD`/`SMTP_FROM_EMAIL`.

Khi demo, đăng nhập một tài khoản theo kịch bản bất thường (ví dụ IP hoặc thiết bị lạ, xem [`demo-guide.md`](demo-guide.md)). Trang hiện
"Mã xác thực đã được gửi đến email ex\*\*\*e@gmail.com." (địa chỉ đã che); mở Gmail, lấy mã trong thư "Mã xác thực đăng nhập", nhập mã
và nhận "Đăng nhập thành công". Nút "Gửi lại mã" mở sau 60 giây. Nhật ký trên dashboard quản trị ghi `otp_sent`/`otp_delivery_failed`
(không chứa mã).
