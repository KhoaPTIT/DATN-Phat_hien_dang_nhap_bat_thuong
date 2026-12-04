# Hệ thống phát hiện đăng nhập bất thường

Đồ án tốt nghiệp — *Anomaly Login Detection System*.

Mỗi lần đăng nhập vào một web app mẫu được chấm điểm rủi ro 0–100 bằng **24 luật phát hiện** (bật/tắt và chỉnh tham số được lúc chạy)
kết hợp **hai mô hình học máy**: `hybrid_cp2` (LightGBM, huấn luyện trên bộ dữ liệu học thuật RBA) và mô hình địa lý – thời gian
(Isolation Forest). Từ điểm rủi ro, hệ thống ra một hành động — **cho qua**, **cảnh báo**, **xác thực thêm bằng OTP** hoặc **khoá tạm** —
và đẩy cảnh báo tức thời lên dashboard quản trị kèm giải thích bằng tiếng Việt.

---

## Mục lục

1. [Chức năng chính](#1-chức-năng-chính)
2. [Kiến trúc hệ thống](#2-kiến-trúc-hệ-thống)
3. [Công nghệ sử dụng](#3-công-nghệ-sử-dụng)
4. [Cấu trúc thư mục](#4-cấu-trúc-thư-mục)
5. [Yêu cầu môi trường](#5-yêu-cầu-môi-trường)
6. [Thành phần cần tải riêng](#6-thành-phần-cần-tải-riêng)
7. [Cấu hình `.env`](#7-cấu-hình-env)
8. [Cài đặt và chạy trên Windows](#8-cài-đặt-và-chạy-trên-windows)
9. [Cài đặt và chạy trên Ubuntu](#9-cài-đặt-và-chạy-trên-ubuntu)
10. [Truy cập trang người dùng và trang quản trị](#10-truy-cập-trang-người-dùng-và-trang-quản-trị)
11. [Khởi tạo tài khoản kiểm thử](#11-khởi-tạo-tài-khoản-kiểm-thử)
12. [Kiểm thử các hành vi bất thường](#12-kiểm-thử-các-hành-vi-bất-thường)
13. [Chạy bộ test tự động](#13-chạy-bộ-test-tự-động)
14. [Trang đăng nhập công khai (tuỳ chọn)](#14-trang-đăng-nhập-công-khai-tuỳ-chọn)
15. [Lỗi thường gặp](#15-lỗi-thường-gặp)
16. [Tài liệu chi tiết](#16-tài-liệu-chi-tiết)

---

## 1. Chức năng chính

**Phát hiện và phản ứng**

- 24 luật phát hiện chia 4 nhóm (danh mục đầy đủ: [`docs/rule-catalog.md`](docs/rule-catalog.md)):

  | Nhóm | Luật |
  |---|---|
  | Đoán và dò mật khẩu | dò mật khẩu một tài khoản, nhồi thông tin đăng nhập, rải mật khẩu chậm, dò mật khẩu phân tán, dò danh sách tài khoản, thành công sau chuỗi sai, đoán mã OTP liên tục, tiếp tục thử khi đang bị khoá, một IP đăng nhập thành công vào nhiều tài khoản |
  | Tự động hoá | User-Agent là bot, client kịch bản/công cụ, xoay User-Agent, nhịp thử đều như máy, đăng nhập thành công dồn dập |
  | Ngữ cảnh tài khoản | di chuyển bất khả thi, đăng nhập cùng lúc từ nhiều quốc gia, tài khoản bị thử từ nhiều quốc gia, tài khoản ngủ đông đăng nhập lại, đăng nhập từ nhà mạng cực hiếm |
  | Danh tiếng hạ tầng | Tor exit node, dải IP datacenter, dải IP VPN thương mại, nguồn nằm trong blocklist, Tor/VPN/datacenter kèm thiết bị lạ |

- Hai mô hình học máy (`backend/ml/artifacts/`) kết hợp với luật trong bộ chấm điểm hybrid (`backend/app/detection/hybrid/`).
  Thiếu tệp mô hình thì hệ thống tự rơi về chế độ chỉ luật, không lỗi.
- Phản ứng tự động theo ngưỡng điểm: cảnh báo, yêu cầu OTP, khoá tạm tài khoản hoặc IP nguồn.
- **OTP**: khi cần xác thực thêm, backend tạo mã OTP. Đây là bản demo: mã được trả về trong phản hồi và hiện trên trang để thử nghiệm
  (hệ thống thật cần gửi qua SMS/email — chưa tích hợp).
- Gom cảnh báo: mỗi sự cố trên một tài khoản là một cảnh báo; nhiều tài khoản bị tấn công từ cùng hạ tầng được gom thành **chiến dịch**.
- Hồ sơ hành vi từng tài khoản (thiết bị, vị trí, giờ đăng nhập quen) — chỉ bổ sung từ những lần đăng nhập thực sự vào được.

**Dashboard quản trị (real-time qua WebSocket)**

- Thẻ số tổng hợp, biểu đồ điểm rủi ro từng lần thử, bản đồ đăng nhập, log đăng nhập.
- Danh sách cảnh báo kèm bằng chứng (luật nào khớp, đóng góp của từng mô hình), nút đánh dấu *Đúng* / *Báo nhầm*.
- Quản lý khoá tạm và blocklist (mở khoá thủ công).
- Trang chiến dịch tấn công, trang cấu hình luật (bật/tắt, chỉnh tham số không cần sửa mã), hồ sơ rủi ro từng tài khoản.

**Công cụ đi kèm**

- `attack-sim/`: script gửi HTTP thật tới backend để giả lập tấn công (giả lập IP nguồn qua `X-Forwarded-For`).
- `demo/` và hai tệp `.bat`: khởi động / dừng / làm sạch toàn bộ hệ thống bằng một lệnh hoặc bấm đúp (Windows).
- `backend/scripts/`: tạo tài khoản quản trị, sinh dữ liệu mẫu, kịch bản mô phỏng, đo hiệu năng.
- `backend/ml/`: mã huấn luyện và đánh giá mô hình.

## 2. Kiến trúc hệ thống

```
  Trình duyệt người dùng                         Trình duyệt quản trị
  (frontend /login, hoặc public-web)             (frontend /admin/login, /dashboard)
            │  POST /login, /login/verify-otp               │  REST (JWT)  +  WebSocket /ws/alerts
            ▼                                               ▼
  ┌──────────────────────────────── Backend FastAPI (backend/app) ─────────────────────────────────┐
  │  routers/auth ──► detection/pipeline                                                           │
  │                     ├─ ngữ cảnh đăng nhập: GeoIP (GeoLite2), ASN, User-Agent, thiết bị          │
  │                     ├─ rule engine: 24 luật + bộ đếm cửa sổ trượt (Redis) + threat-intel        │
  │                     ├─ mô hình ML: hybrid_cp2 (LightGBM) + địa lý–thời gian (Isolation Forest)  │
  │                     ├─ hybrid combine ─► điểm 0–100 ─► hành động (cho qua/cảnh báo/OTP/khoá)    │
  │                     └─ alert intelligence: gộp sự cố, chiến dịch ─► phát WebSocket              │
  │  routers/alerts, campaigns, rules, users, blocklist, dashboard, model_health, admin, ws        │
  └───────────────┬───────────────────────────────────────┬──────────────────────────────────────┘
                  ▼                                       ▼
        PostgreSQL 16 (Alembic)                   Redis 7 (bộ đếm, khoá tạm)
```

Tuỳ chọn: `backend/public_gateway` là proxy chỉ cho phép `POST /login` và `POST /login/verify-otp`, dùng khi đưa trang `public-web`
ra Internet qua Cloudflare Tunnel (mục 14). Mô tả kiến trúc đầy đủ: [`docs/architecture.md`](docs/architecture.md).

## 3. Công nghệ sử dụng

| Thành phần | Công nghệ |
|---|---|
| Backend | Python 3.11, FastAPI, Uvicorn, SQLAlchemy 2, Alembic, Pydantic Settings, PyJWT, bcrypt |
| Cơ sở dữ liệu | PostgreSQL 16, Redis 7 (Docker Compose) |
| Học máy | scikit-learn, LightGBM, SHAP, pandas, NumPy, joblib, DuckDB, PyArrow |
| Ngữ cảnh IP / thiết bị | MaxMind GeoLite2 (`geoip2`), danh sách Tor/VPN/datacenter công khai, `user-agents` |
| Frontend quản trị + web app mẫu | React 19, Vite, React Router, Axios, Recharts, Leaflet |
| Trang đăng nhập công khai | React 19, Vite (`public-web/`), Cloudflare Pages + Tunnel (tuỳ chọn) |
| Kiểm thử | pytest, httpx, fakeredis, ruff, oxlint |

Phiên bản chính xác: `backend/requirements.txt`, `frontend/package.json`, `public-web/package.json` (kèm `package-lock.json`).

## 4. Cấu trúc thư mục

```
.
├── backend/
│   ├── app/                    # Ứng dụng FastAPI
│   │   ├── routers/            #   API: đăng nhập, OTP, quản trị, cảnh báo, chiến dịch, luật, người dùng, WebSocket...
│   │   ├── detection/          #   Pipeline phát hiện
│   │   │   ├── engine/         #     Rule engine: 24 luật, registry, threat-intel, replay
│   │   │   └── hybrid/         #     Kết hợp luật + ML, hồ sơ hiệu chỉnh (profiles/*.json)
│   │   ├── utils/              #   Thiết bị, mạng, bảo mật
│   │   ├── models.py, schemas.py, config.py, main.py
│   ├── alembic/                # Migration cơ sở dữ liệu (11 phiên bản)
│   ├── ml/                     # Huấn luyện / đánh giá mô hình
│   │   ├── artifacts/          #   Mô hình đã huấn luyện mà backend nạp khi chạy
│   │   └── data/               #   Dữ liệu mẫu nhỏ (features.csv, labels.csv)
│   ├── public_gateway/         # Proxy giới hạn API cho trang công khai (tuỳ chọn)
│   ├── scripts/                # Tạo admin, dữ liệu demo, mô phỏng, đo hiệu năng, tải threat-intel
│   ├── tests/                  # Bộ test pytest
│   ├── geoip/                  # Đặt GeoLite2-City.mmdb, GeoLite2-ASN.mmdb tại đây (tải riêng)
│   └── requirements.txt
├── frontend/                   # React/Vite: web app mẫu (/login) + khu quản trị (/admin/login, /dashboard)
├── public-web/                 # React/Vite: trang đăng nhập người dùng độc lập (triển khai công khai)
├── attack-sim/                 # Script giả lập tấn công
├── demo/                       # start.ps1, stop.ps1, reset.ps1, open.ps1 (Windows)
├── deployment/                 # public.ps1 + public.env.example: đưa trang đăng nhập ra Internet (tuỳ chọn)
├── docs/                       # Tài liệu thiết kế, đánh giá, hướng dẫn
├── docker-compose.yml          # PostgreSQL + Redis
├── .env.example                # Mẫu cấu hình
├── Mở trang khách hàng.bat     # Bấm đúp: khởi động (nếu cần) và mở trang đăng nhập người dùng
└── Mở trang quản trị.bat       # Bấm đúp: khởi động (nếu cần) và mở trang quản trị
```

## 5. Yêu cầu môi trường

| Phần mềm | Phiên bản | Ghi chú |
|---|---|---|
| Python | 3.11 | Bộ phụ thuộc đã được cài và kiểm thử trên Python 3.11 |
| Node.js | 20 trở lên (đã thử với 22) | kèm npm |
| Docker + Docker Compose | Docker Desktop (Windows) hoặc Docker Engine + plugin compose (Ubuntu) | chạy PostgreSQL 16 và Redis 7 |
| Git | bất kỳ | |
| Dung lượng trống | khoảng 2 GB | venv Python (~800 MB) + node_modules + image Docker |

Các cổng mặc định (chỉ mở trên `127.0.0.1`): `5432` PostgreSQL, `6379` Redis, `8000` backend, `5173` frontend, `5174` public-web (dev),
`8080` proxy công khai (tuỳ chọn).

## 6. Thành phần cần tải riêng

Các thành phần sau **không có trong repo** (vì giấy phép hoặc dung lượng) và cần tải sau khi clone:

| Thành phần | Bắt buộc? | Cách lấy |
|---|---|---|
| `backend/geoip/GeoLite2-City.mmdb`, `GeoLite2-ASN.mmdb` | Cần cho các luật vị trí/nhà mạng, bản đồ và `demo\start.ps1` | Tài khoản MaxMind miễn phí, xem [`backend/geoip/README.md`](backend/geoip/README.md) và [`docs/geoip-setup.md`](docs/geoip-setup.md). Giấy phép GeoLite2 không cho phép đăng lại công khai nên repo không kèm. |
| `backend/threat_intel/` (Tor, VPN, datacenter) | Cần cho nhóm luật danh tiếng hạ tầng, `demo\start.ps1` và `attack-sim/demo_all.py` | `python -m scripts.update_threat_feeds` (tải từ Tor Project và X4BNet/lists_vpn) |
| Bộ dữ liệu RBA (~9 GB), LANL | Không — chỉ cần khi huấn luyện lại / tái lập số đo | [`docs/rba-data-card.md`](docs/rba-data-card.md), [`docs/lanl-validation.md`](docs/lanl-validation.md) |
| Dependency Python / Node | Có | `pip install -r requirements.txt`, `npm ci` |

Tệp mô hình đã huấn luyện (`backend/ml/artifacts/rba/hybrid_cp2.joblib` ~26 MB, `isolation_forest.joblib`, `scaler.joblib`,
`meta.json`) **có sẵn trong repo**, không cần Git LFS (đều dưới 50 MB).

## 7. Cấu hình `.env`

Sao chép `.env.example` thành `.env` ở thư mục gốc. Backend, Docker Compose, frontend (Vite) và `scripts/demo.py` đều đọc file này.

| Biến | Ý nghĩa | Giá trị mẫu |
|---|---|---|
| `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, `POSTGRES_PORT` | Tài khoản / cổng container PostgreSQL | `lad_user` / `lad_password` / `lad_db` / `5432` |
| `DATABASE_URL` | Chuỗi kết nối backend dùng (phải khớp các biến trên) | `postgresql+psycopg2://lad_user:lad_password@localhost:5432/lad_db` |
| `REDIS_PORT`, `REDIS_URL` | Redis | `6379`, `redis://localhost:6379/0` |
| `GEOIP_DB_PATH`, `GEOIP_ASN_DB_PATH` | Đường dẫn GeoLite2 (tính từ `backend/`) | `./geoip/GeoLite2-City.mmdb`, `./geoip/GeoLite2-ASN.mmdb` |
| `JWT_SECRET_KEY` | Khoá ký token quản trị. Đặt chuỗi ngẫu nhiên ≥ 32 byte | xem lệnh bên dưới |
| `APP_ENV` | `development` hoặc `production` | `development` |
| `FRONTEND_ORIGIN` | Nguồn được phép gọi API (CORS), nhiều nguồn cách nhau dấu phẩy | `http://localhost:5173` |
| `TRUST_FORWARDED_FOR` | Tin header `X-Forwarded-For` (để `attack-sim` giả lập IP). **Chỉ bật khi chạy cục bộ** | `false` |
| `SCORING_FAILURE_ACTION` | Khi bộ chấm điểm lỗi mà mật khẩu đúng: `step_up` (đòi OTP) hoặc `allow` | `step_up` |
| `VITE_API_BASE_URL`, `VITE_WS_BASE_URL` | Địa chỉ backend cho frontend | `http://localhost:8000`, `ws://localhost:8000` |

Tạo khoá JWT ngẫu nhiên:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Nếu giữ giá trị mẫu, ở `development` backend tự dùng một khoá ngẫu nhiên tạm (phải đăng nhập quản trị lại sau mỗi lần khởi động);
ở `production` backend từ chối khởi động. Khi chạy bằng `demo\start.ps1`, khoá riêng được tự tạo ở `demo/.jwt_secret` (không vào git).

> Không commit `.env`, `deployment/public.env`, `public-web/.env` — đã có trong `.gitignore`.

## 8. Cài đặt và chạy trên Windows

### 8.1. Cài đặt lần đầu

Mở **PowerShell** tại thư mục dự án:

```powershell
git clone <url-repo> DATN-Source-GitHub
cd DATN-Source-GitHub
Copy-Item .env.example .env          # rồi sửa JWT_SECRET_KEY trong .env

# Backend: venv phải nằm đúng ở backend\venv (các script demo dùng đường dẫn này)
cd backend
py -3.11 -m venv venv
.\venv\Scripts\python.exe -m pip install --upgrade pip
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\python.exe -m scripts.update_threat_feeds      # tải danh sách Tor/VPN/datacenter
# Chép GeoLite2-City.mmdb và GeoLite2-ASN.mmdb vào backend\geoip\ (mục 6)
cd ..

# Frontend quản trị + web app mẫu
cd frontend; npm ci; cd ..
# (Tuỳ chọn) trang đăng nhập công khai
cd public-web; npm ci; cd ..
```

### 8.2. Cách 1 — chạy demo bằng một lệnh (khuyên dùng)

Mở Docker Desktop, sau đó:

```powershell
powershell -ExecutionPolicy Bypass -File demo\start.ps1
```

Script lần lượt: kiểm tra/bật Docker → `docker compose up -d` (PostgreSQL, Redis) → dựng **DB demo riêng `lad_demo`** (Redis db 3),
chạy migration và tạo tài khoản thử nghiệm → kiểm tra điều kiện (`scripts.demo check`) → mở backend (cổng 8000) và frontend (cổng 5173)
trong hai cửa sổ riêng → mở trình duyệt.

Hoặc **bấm đúp** `Mở trang khách hàng.bat` / `Mở trang quản trị.bat`: hệ thống chưa chạy thì tự khởi động như trên rồi mở trang.

| Việc | Lệnh |
|---|---|
| Dừng backend + frontend (Docker vẫn chạy, dữ liệu giữ nguyên) | `powershell -ExecutionPolicy Bypass -File demo\stop.ps1` |
| Xoá sạch dữ liệu demo, dựng lại và khởi động | `powershell -ExecutionPolicy Bypass -File demo\reset.ps1` |
| Kiểm tra điều kiện | `cd backend; .\venv\Scripts\python.exe -m scripts.demo check` |
| Tắt PostgreSQL/Redis | `docker compose down` (giữ dữ liệu) |

`demo\start.ps1` dừng lại nếu `scripts.demo check` còn mục ✗ — thường gặp nhất là thiếu GeoLite2 hoặc `threat_intel/` (mục 6).
`reset` chỉ xoá DB có tên kết thúc bằng `_demo`; DB phát triển `lad_db` không bị đụng tới.

### 8.3. Cách 2 — chạy thủ công (môi trường phát triển, DB `lad_db`)

```powershell
docker compose up -d                 # PostgreSQL + Redis; chờ trạng thái healthy: docker ps

# Terminal 1 — backend
cd backend
.\venv\Scripts\activate
alembic upgrade head
python -m scripts.create_admin --username admin --password "<mat-khau-manh>"
uvicorn app.main:app --reload --port 8000 --no-proxy-headers

# Terminal 2 — frontend
cd frontend
npm run dev                          # http://localhost:5173
```

Kiểm tra backend: `http://localhost:8000/health` trả `{"status":"ok","database":"connected"}`; tài liệu API tự sinh tại
`http://localhost:8000/docs`. Tạo dữ liệu người dùng thử nghiệm cho DB này: mục 11.

## 9. Cài đặt và chạy trên Ubuntu

Các script `demo\*.ps1` và tệp `.bat` dành cho Windows; trên Ubuntu chạy các bước tương đương bằng tay.

```bash
# Phụ thuộc hệ thống (Ubuntu 22.04/24.04). Nếu bản phân phối không có python3.11, dùng PPA deadsnakes hoặc pyenv.
sudo apt update
sudo apt install -y git python3.11 python3.11-venv curl
# Node.js 20+ (ví dụ qua NodeSource hoặc nvm) và Docker Engine + plugin compose theo hướng dẫn chính thức của Docker.

git clone <url-repo> DATN-Source-GitHub
cd DATN-Source-GitHub
cp .env.example .env                 # sửa JWT_SECRET_KEY

docker compose up -d                 # PostgreSQL + Redis
docker ps                            # chờ lad_postgres, lad_redis ở trạng thái healthy

cd backend
python3.11 -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
python -m scripts.update_threat_feeds
# chép GeoLite2-City.mmdb, GeoLite2-ASN.mmdb vào backend/geoip/
```

**Chạy trên DB demo** (giống `demo\start.ps1`: DB `lad_demo`, Redis db 3, có tài khoản thử nghiệm):

```bash
cd backend && source venv/bin/activate
python -c "import secrets; print(secrets.token_urlsafe(48))" > ../demo/.jwt_secret   # khoá JWT riêng, một lần
python -m scripts.demo ensure        # tạo lad_demo + migration + dữ liệu thử nghiệm (lần sau giữ nguyên dữ liệu)
python -m scripts.demo check         # mọi mục phải là ✓
set -a; eval "$(python -m scripts.demo env)"; set +a     # nạp DATABASE_URL, REDIS_URL, TRUST_FORWARDED_FOR, JWT_SECRET_KEY của demo
uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers
```

Terminal khác:

```bash
cd frontend
npm ci
npm run dev                          # http://localhost:5173
```

**Chạy trên DB phát triển `lad_db`**: trong `backend/` với venv đã kích hoạt, chạy `alembic upgrade head`, tạo admin bằng
`python -m scripts.create_admin --username admin --password "<mat-khau-manh>"`, rồi
`uvicorn app.main:app --reload --port 8000 --no-proxy-headers`.

Làm sạch dữ liệu demo: `python -m scripts.demo reset` (chỉ xoá DB `lad_demo` và Redis db 3).

## 10. Truy cập trang người dùng và trang quản trị

| Trang | Địa chỉ | Ghi chú |
|---|---|---|
| Web app mẫu (trang đăng nhập người dùng) | http://localhost:5173/login | hệ thống được giám sát |
| Đăng nhập quản trị | http://localhost:5173/admin/login | tài khoản quản trị tách biệt với người dùng |
| Dashboard giám sát | http://localhost:5173/dashboard | góc trên hiện trạng thái real-time khi WebSocket kết nối |
| Chiến dịch tấn công | http://localhost:5173/dashboard/campaigns | |
| Cấu hình luật | http://localhost:5173/dashboard/rules | |
| Hồ sơ tài khoản | bấm tên tài khoản trên dashboard | `/dashboard/users/:id` |
| Backend health / tài liệu API | http://localhost:8000/health, http://localhost:8000/docs | |
| Trang đăng nhập độc lập `public-web` (dev) | http://localhost:5174/login | cần proxy `public_gateway`, mục 14 |

## 11. Khởi tạo tài khoản kiểm thử

**DB demo `lad_demo`** (`demo\start.ps1` hoặc `python -m scripts.demo ensure|reset`) tự tạo:

| Vai trò | Tài khoản | Mật khẩu |
|---|---|---|
| Người dùng thử nghiệm | `user001` … `user025` | `Demo@12345` |
| Quản trị | `admin_demo` | `Admin@Demo2026` |

Dữ liệu sinh với seed cố định: mỗi tài khoản có khoảng 60 ngày lịch sử đăng nhập kết thúc hôm qua, giúp hệ thống có hành vi "quen" để so
sánh. Đây là **tài khoản thử nghiệm công khai**, chỉ dùng trên máy cục bộ — không dùng cho hệ thống thật.

**DB phát triển `lad_db`**:

```bash
cd backend      # venv đã kích hoạt
python -m scripts.create_admin --username admin --password "<mat-khau-manh>"
python -m scripts.generate_labeled_anomalies --reset      # 25 người dùng user001–user025 (mật khẩu Demo@12345) + lịch sử có nhãn
```

## 12. Kiểm thử các hành vi bất thường

Mở dashboard quản trị trước để quan sát cảnh báo hiện theo thời gian thực.

### 12.1. Thao tác tay trên trình duyệt

Tại `http://localhost:5173/login`:

- Nhập sai mật khẩu nhiều lần cho cùng một tài khoản → cảnh báo dò mật khẩu.
- Sai vài lần rồi nhập đúng → hệ thống yêu cầu OTP (mã demo hiện ngay trên trang).
- Đăng nhập đúng bằng trình duyệt/thiết bị khác thường → có thể bị yêu cầu OTP.

Mọi thao tác từ trình duyệt trên máy đều có IP `127.0.0.1`. Nếu một thao tác làm khoá IP này, vào mục khoá tạm trên dashboard và bấm
mở khoá.

### 12.2. Script giả lập tấn công (`attack-sim/`)

Các script giả lập IP kẻ tấn công qua `X-Forwarded-For`, nên backend phải tin header này: `demo\start.ps1` / `scripts.demo env` tự bật;
nếu chạy thủ công thì đặt `TRUST_FORWARDED_FOR=true` trong `.env` (chỉ trên máy cục bộ) và khởi động lại backend.

```powershell
cd attack-sim
..\backend\venv\Scripts\python.exe demo_all.py               # 7 kịch bản liên tiếp, Enter để sang kịch bản tiếp theo
..\backend\venv\Scripts\python.exe demo_all.py --auto 8      # tự chạy, nghỉ 8 giây giữa các kịch bản
..\backend\venv\Scripts\python.exe demo_all.py --only 4      # chỉ chạy kịch bản số 4

..\backend\venv\Scripts\python.exe brute_force.py --target user011
..\backend\venv\Scripts\python.exe credential_stuffing.py
..\backend\venv\Scripts\python.exe success_after_fail.py --target user012 --correct-password Demo@12345
..\backend\venv\Scripts\python.exe impossible_travel.py --target user013 --password Demo@12345
```

Trên Ubuntu thay `..\backend\venv\Scripts\python.exe` bằng `../backend/venv/bin/python`. Mọi script nhận `--base-url`
(mặc định `http://127.0.0.1:8000`), `--source-ip`, `--delay`, `--tool-ua`. Kết quả kỳ vọng của từng script: [`attack-sim/README.md`](attack-sim/README.md).
Kịch bản cần vị trí địa lý (di chuyển bất khả thi, quốc gia lạ) chỉ cho kết quả đúng khi đã có GeoLite2.

### 12.3. Kịch bản mô phỏng mở rộng (backend)

```bash
cd backend      # venv đã kích hoạt
python -m scripts.attack_scenario_runner       # thư viện kịch bản v2 (botnet, dò tài khoản, kẻ tấn công tinh vi...)
python -m scripts.alert_intelligence_sim       # gom cảnh báo / chiến dịch
python -m scripts.feedback_loop_sim            # vòng phản hồi Đúng/Báo nhầm
python -m scripts.automated_response_sim       # phản ứng tự động: OTP, khoá
```

Lưu ý: một số script này ghi đè tệp kết quả trong `docs/` (ví dụ `attack_scenario_runner` ghi `docs/attack-scenarios-v2.md`). Đọc
[`docs/getting-started.md`](docs/getting-started.md) mục 6b trước khi chạy.

Kịch bản demo trình bày gợi ý và cách xử lý sự cố: [`docs/demo-guide.md`](docs/demo-guide.md).

## 13. Chạy bộ test tự động

```bash
cd backend      # venv đã kích hoạt
python -m pytest -q
```

Bộ test dùng SQLite trong bộ nhớ và Redis giả lập (fakeredis), **không cần Docker** và không đụng dữ liệu thật. Một số test cần dữ liệu
GeoLite2 thật trong `backend/geoip/`; thiếu tệp thì các test đó thất bại. Kiểm tra tĩnh: `ruff check .` (backend), `npm run lint`
(frontend, public-web).

## 14. Trang đăng nhập công khai (tuỳ chọn)

`public-web/` là trang đăng nhập người dùng tách riêng để đưa ra Internet (Cloudflare Pages), gọi backend qua proxy
`backend/public_gateway` (chỉ mở `POST /login` và `POST /login/verify-otp`) và Cloudflare Tunnel. Backend, CSDL, Redis và dashboard
quản trị vẫn chỉ nghe trên máy cục bộ.

Chạy thử cục bộ (sau khi backend đang chạy ở cổng 8000):

```powershell
Copy-Item deployment\public.env.example deployment\public.env      # sửa theo máy, không chứa bí mật
powershell -ExecutionPolicy Bypass -File deployment\public.ps1 start -NoTunnel   # chỉ bật proxy :8080
cd public-web; npm run dev                                          # http://localhost:5174/login
```

Đưa ra Internet cần tài khoản Cloudflare của chính bạn, `cloudflared` và `wrangler`; xem chú thích đầu `deployment/public.ps1` và
[`public-web/README.md`](public-web/README.md). Giá trị `PAGES_ORIGIN` / `PAGES_PROJECT` trong `public.env.example` là ví dụ — đổi thành
project Pages của bạn.

## 15. Lỗi thường gặp

| Triệu chứng | Cách xử lý |
|---|---|
| `demo\start.ps1` báo ✗ GeoIP hoặc `threat_intel/` | Tải GeoLite2 và chạy `python -m scripts.update_threat_feeds` (mục 6) |
| `Không thấy ...\backend\venv\Scripts\python.exe` | venv phải tạo đúng tại `backend\venv` (mục 8.1) |
| Không chạy được script `.ps1` | Chạy qua `powershell -ExecutionPolicy Bypass -File ...` như hướng dẫn |
| `docker compose` lỗi kết nối | Docker Desktop chưa khởi động xong; chờ rồi thử lại |
| Cổng 5432/6379/8000/5173 đang bận | Tắt chương trình đang dùng cổng hoặc đổi cổng trong `.env` |
| Frontend báo lỗi CORS / không gọi được API | Backend chưa chạy, hoặc `VITE_API_BASE_URL` / `FRONTEND_ORIGIN` không khớp |
| Chữ tiếng Việt lỗi khi chạy script Python trên Windows | `set PYTHONIOENCODING=utf-8` |
| Log backend báo thiếu artifact / chữ ký đặc trưng không khớp | Kiểm tra 4 tệp trong `backend/ml/artifacts/`; hệ thống vẫn chạy ở chế độ chỉ luật |

Thêm: [`docs/getting-started.md`](docs/getting-started.md), [`docs/demo-guide.md`](docs/demo-guide.md) mục *Sự cố thường gặp*.

## 16. Tài liệu chi tiết

| Chủ đề | Tài liệu |
|---|---|
| Mục lục tài liệu | [`docs/README.md`](docs/README.md) |
| Kiến trúc | [`docs/architecture.md`](docs/architecture.md) |
| Hợp đồng API | [`docs/api-contract.md`](docs/api-contract.md) |
| Lược đồ CSDL | [`docs/db-schema.md`](docs/db-schema.md) |
| Danh mục luật | [`docs/rule-catalog.md`](docs/rule-catalog.md) |
| Bộ chấm điểm hybrid | [`docs/hybrid-risk-engine.md`](docs/hybrid-risk-engine.md) |
| Mô hình ML | [`docs/model-card-rba.md`](docs/model-card-rba.md), [`docs/ml-evaluation-v2.md`](docs/ml-evaluation-v2.md) |
| Cài đặt GeoLite2 | [`docs/geoip-setup.md`](docs/geoip-setup.md) |
| Hướng dẫn demo | [`docs/demo-guide.md`](docs/demo-guide.md) |
| Tái lập số đo | [`docs/reproduction-guide.md`](docs/reproduction-guide.md) |
| Rà soát bảo mật | [`docs/security-review.md`](docs/security-review.md) |

Các số đo đánh giá (độ phủ hành vi, tỉ lệ báo nhầm, hiệu năng) được trình bày cùng phương pháp đo trong các tài liệu trên. Bộ RBA là dữ
liệu tổng hợp và bộ kịch bản tấn công do nhóm tự dựng, không phải tấn công thật ngoài đời.

## Bản quyền dữ liệu bên thứ ba

- **MaxMind GeoLite2**: không kèm theo repo; người dùng tự tải và tuân thủ GeoLite2 End User License Agreement của MaxMind.
- **Danh sách Tor exit / VPN / datacenter**: tải từ Tor Project và dự án X4BNet/lists_vpn bằng `scripts/update_threat_feeds.py`;
  không kèm theo repo.
- **Bộ dữ liệu RBA** (Wiefling và cộng sự) và **LANL**: không kèm theo repo; xem điều khoản của từng bộ trong `docs/`.
