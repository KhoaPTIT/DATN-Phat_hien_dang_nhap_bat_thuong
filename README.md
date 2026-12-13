# Hệ thống phát hiện đăng nhập bất thường

Đồ án tốt nghiệp (Anomaly Login Detection System). Mỗi lần đăng nhập vào một web app mẫu được chấm điểm rủi ro 0-100 bằng
bộ luật phát hiện kết hợp hai mô hình học máy, từ đó hệ thống quyết định cho qua, cảnh báo, yêu cầu xác thực thêm bằng mã OTP
gửi qua email, hoặc khoá tạm. Cảnh báo hiện tức thời trên dashboard quản trị kèm giải thích bằng tiếng Việt.

## Chức năng chính

- **Bộ luật phát hiện**: 24 luật trong 4 nhóm (đoán và dò mật khẩu, tự động hoá, ngữ cảnh tài khoản, danh tiếng hạ tầng), dùng
  bộ đếm cửa sổ thời gian trên Redis. Quản trị viên bật/tắt và chỉnh tham số khi hệ thống đang chạy. Danh mục luật sinh tự động
  từ mã: [`docs/rule-catalog.md`](docs/rule-catalog.md).
- **Mô hình học máy**: `hybrid_cp2` (huấn luyện trên bộ dữ liệu RBA) và mô hình địa lý-thời gian (Isolation Forest).
- **Chấm điểm rủi ro**: gộp bằng chứng của luật, mô hình và danh tiếng IP bằng noisy-OR có trọng số, ra một điểm 0-100 và một
  hành động theo ngưỡng của hồ sơ hiệu chỉnh (cảnh báo từ 32, xác thực thêm từ 58, khoá từ 70). Luật xác định có thể ép hành
  động tối thiểu. Mật khẩu đúng mà không có bằng chứng mạnh thì tối đa chỉ yêu cầu OTP; mật khẩu sai ở mức xác thực thêm thì
  khoá IP nguồn thay vì khoá tài khoản đang bị thử.
- **Cảnh báo và phản ứng tự động**: mỗi sự cố là một cảnh báo (gộp theo cửa sổ trượt 15 phút), gợi ý họ tấn công, xếp hạng ưu
  tiên; tự động yêu cầu OTP hoặc khoá tạm 30 phút; gom nhiều tài khoản bị tấn công từ cùng IP/ASN thành chiến dịch; ngưỡng riêng
  cho từng tài khoản học từ phản hồi "Đúng/Báo nhầm" của quản trị viên.
- **OTP qua Gmail SMTP**: mã 6 số, hết hạn sau 5 phút, tối đa 5 lần nhập sai, lưu dạng HMAC; gửi lại mã sau 60 giây, tối đa
  5 mã mỗi 15 phút cho một tài khoản. Chi tiết: [`docs/otp-email.md`](docs/otp-email.md).
- **Dashboard quản trị**: bản đồ, biểu đồ điểm rủi ro, log đăng nhập, cảnh báo, chiến dịch, danh sách chặn, cấu hình luật, hồ sơ
  rủi ro từng tài khoản, cập nhật qua WebSocket.
- **Trang đăng nhập công khai**: `public-web` triển khai trên Cloudflare Pages, gọi backend qua Cloudflare Tunnel và proxy
  `public_gateway` chỉ cho phép các API đăng nhập.

## Kiến trúc

```
Trình duyệt (public-web / frontend)
        │  POST /login, /login/verify-otp, /login/resend-otp, /login/session, /logout
        ▼
[Cloudflare Pages Functions] ─► [Cloudflare Tunnel] ─► [public_gateway :8080]   (chỉ khi mở ra Internet)
        │
        ▼
Backend FastAPI :8000
  ├─ Cổng /login: kiểm tra khoá, bcrypt, giới hạn gửi OTP
  ├─ Pipeline phát hiện: ghi lần thử → luật → mô hình → gộp điểm → cảnh báo/OTP/khoá/chiến dịch
  ├─ API quản trị (JWT) và WebSocket /ws/alerts
  └─ Gửi OTP (mock hoặc SMTP)
        │
        ├─ PostgreSQL: log đăng nhập, cảnh báo, hồ sơ tài khoản, danh sách chặn, OTP
        ├─ Redis: bộ đếm cửa sổ thời gian của rule engine
        └─ GeoLite2, danh sách Tor/VPN/datacenter, tệp mô hình (backend/ml/artifacts)
```

Mô tả đầy đủ (luồng một lần đăng nhập, cách gộp điểm, giới hạn): [`docs/architecture.md`](docs/architecture.md).
Mục lục tài liệu: [`docs/README.md`](docs/README.md).

## Công nghệ

| Phần | Công nghệ |
|---|---|
| Backend | Python 3.11, FastAPI, SQLAlchemy, Alembic, Pydantic Settings, bcrypt, PyJWT |
| Dữ liệu | PostgreSQL 16, Redis 7 (Docker Compose) |
| Phát hiện | GeoIP2 (MaxMind GeoLite2), user-agents, scikit-learn, LightGBM, SHAP, pandas, DuckDB |
| Frontend | React 19, Vite, React Router, Axios, Recharts, Leaflet |
| Triển khai công khai | Cloudflare Pages (Pages Functions, KV), Cloudflare Tunnel |
| Kiểm thử | pytest, fakeredis, httpx, ruff, oxlint |

## Cấu trúc thư mục

```
.
├── backend/
│   ├── app/                 # FastAPI: routers, models, schemas, cấu hình, gửi OTP
│   │   └── detection/       # pipeline, rule engine (engine/), gộp điểm (hybrid/), mô hình, phản ứng tự động
│   ├── public_gateway/      # proxy công khai đặt trước backend
│   ├── alembic/             # migration cơ sở dữ liệu
│   ├── ml/                  # huấn luyện, hiệu chỉnh, đánh giá; artifacts/ chứa mô hình đã huấn luyện
│   ├── scripts/             # tạo admin, dữ liệu demo, mô phỏng, đo hiệu năng, gửi thử OTP
│   ├── tests/               # bộ kiểm thử pytest
│   ├── geoip/               # nơi đặt GeoLite2-City.mmdb, GeoLite2-ASN.mmdb (tải riêng)
│   └── requirements.txt
├── frontend/                # dashboard quản trị và web app mẫu (React + Vite)
├── public-web/              # trang đăng nhập công khai (Cloudflare Pages); functions/ là proxy /api/*
├── attack-sim/              # script giả lập tấn công qua HTTP
├── demo/                    # khởi động, dừng, làm sạch demo trên Windows
├── deployment/              # mở trang đăng nhập ra Internet (proxy + Cloudflare Tunnel)
├── docs/                    # tài liệu kỹ thuật và ghi chép đánh giá
├── docker-compose.yml       # PostgreSQL + Redis
└── .env.example             # cấu hình mẫu
```

## Yêu cầu môi trường

- Docker Desktop (hoặc Docker Engine + Compose) cho PostgreSQL và Redis.
- Python 3.11.
- Node.js 20 trở lên và npm.
- MaxMind GeoLite2 City và ASN (tài khoản miễn phí), xem [`docs/geoip-setup.md`](docs/geoip-setup.md). Thiếu GeoLite2 thì backend
  vẫn chạy ở chế độ mock nhưng các luật dựa trên vị trí/nhà mạng không hoạt động.
- Tài khoản Gmail có bật xác minh 2 bước nếu muốn gửi OTP thật.

## Cài đặt

```powershell
# 1. Cấu hình
copy .env.example .env            # Linux/macOS: cp .env.example .env
# Sửa .env: đặt JWT_SECRET_KEY là chuỗi ngẫu nhiên dài; không commit .env

# 2. PostgreSQL + Redis (chỉ mở trên 127.0.0.1)
docker compose up -d

# 3. Backend
cd backend
python -m venv venv
venv\Scripts\activate             # Linux/macOS: source venv/bin/activate
pip install -r requirements.txt
alembic upgrade head
python -m scripts.create_admin --username admin --password "<mật khẩu quản trị>"
python -m scripts.update_threat_feeds   # tải danh sách Tor/VPN/datacenter vào backend/threat_intel/

# 4. Frontend
cd ..\frontend
npm ci
```

Đặt `GeoLite2-City.mmdb` và `GeoLite2-ASN.mmdb` vào `backend/geoip/` (xem [`backend/geoip/README.md`](backend/geoip/README.md)).

Các tệp mô hình mà hệ thống nạp khi chạy đã có sẵn trong `backend/ml/artifacts/` (`isolation_forest.joblib`, `scaler.joblib`,
`meta.json`, `rba/hybrid_cp2.joblib`), không cần huấn luyện lại. Bộ dữ liệu RBA chỉ cần khi muốn tái lập phần huấn luyện,
xem [`docs/reproduction-guide.md`](docs/reproduction-guide.md).

## Cấu hình gửi OTP qua Gmail SMTP

Mặc định `OTP_DELIVERY_MODE=mock`: không gửi email, mã trả trong response để kiểm thử. Để gửi thật:

1. Bật xác minh 2 bước cho Gmail dùng để gửi thư, tạo App Password tại <https://myaccount.google.com/apppasswords>.
2. Điền vào `.env`:

   ```env
   OTP_DELIVERY_MODE=smtp
   SMTP_HOST=smtp.gmail.com
   SMTP_PORT=587
   SMTP_USE_TLS=true
   SMTP_USERNAME=<gmail gửi thư>
   SMTP_PASSWORD=<App Password 16 ký tự>
   SMTP_FROM_EMAIL=<gmail gửi thư>
   OTP_DEMO_RECIPIENT=<hộp thư nhận mã khi demo; để trống thì gửi tới email của tài khoản>
   ```

3. Gửi thử một email (không cần chạy backend): `cd backend && python -m scripts.send_test_otp_email`.

Khi `APP_ENV=production`, backend không khởi động nếu dùng chế độ `mock` hoặc có đặt `OTP_DEMO_RECIPIENT`. Hướng dẫn đầy đủ và
các bảo đảm an toàn: [`docs/otp-email.md`](docs/otp-email.md).

## Khởi động

**Demo trên Windows (một lệnh):**

```powershell
powershell -ExecutionPolicy Bypass -File demo\start.ps1   # dừng: demo\stop.ps1, làm sạch dữ liệu: demo\reset.ps1
```

Script bật Docker, dựng DB demo riêng `lad_demo` (25 tài khoản `user001`-`user025`, mật khẩu `Demo@12345`; quản trị
`admin_demo` / `Admin@Demo2026`), kiểm tra điều kiện, mở backend, frontend và trình duyệt. Cũng có thể bấm đúp
`Mở trang khách hàng.bat` hoặc `Mở trang quản trị.bat`. Kịch bản demo: [`docs/demo-guide.md`](docs/demo-guide.md).

**Chạy thủ công:**

```powershell
cd backend
uvicorn app.main:app --port 8000 --no-proxy-headers       # API: http://localhost:8000

cd frontend
npm run dev                                               # http://localhost:5173 (/login: web app mẫu, /admin/login: quản trị)
```

**Giả lập tấn công** (cần `TRUST_FORWARDED_FOR=true` khi demo cục bộ):

```powershell
cd attack-sim
..\backend\venv\Scripts\python.exe demo_all.py
```

**Trang đăng nhập công khai** (proxy + Cloudflare Tunnel): `deployment\public.ps1`, cấu hình trong `deployment\public.env`
(tạo từ `deployment/public.env.example`), xem thêm [`public-web/README.md`](public-web/README.md).

## Kiểm thử

```powershell
cd backend
venv\Scripts\python.exe -m pytest          # SQLite in-memory + fakeredis, không cần Docker
venv\Scripts\ruff.exe check .

cd ..\frontend
npm run lint
npm run build
```

Một số test cần GeoLite2 hoặc bộ dữ liệu RBA sẽ bỏ qua hoặc báo lỗi thiếu dữ liệu khi chưa có các tệp đó.

## Giới hạn

- Bộ dữ liệu RBA là dữ liệu tổng hợp và bộ kịch bản có nhãn do nhóm tự dựng, không phải tấn công thật ngoài đời. Kiểm chứng trên
  log thật chỉ có ở phần LANL ([`docs/lanl-validation.md`](docs/lanl-validation.md)).
- Fingerprint thiết bị là hash của User-Agent, nên hai máy cùng loại và cùng trình duyệt sẽ trùng.
- Danh sách Tor/VPN/datacenter công khai không đầy đủ và có thể báo nhầm; luật datacenter và VPN mặc định ở chế độ theo dõi.
- Script demo và triển khai viết cho Windows (PowerShell); trên Linux cần chạy các lệnh tương ứng bằng tay.
- GeoLite2, danh sách threat-intel và bộ dữ liệu RBA không kèm trong mã nguồn vì giấy phép và dung lượng, phải tải riêng.

Các giới hạn khác và số đo đánh giá: [`docs/architecture.md`](docs/architecture.md) mục 5 và 6.
