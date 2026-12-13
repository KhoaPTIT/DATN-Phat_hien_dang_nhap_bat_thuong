# Chạy hệ thống trong môi trường phát triển

Tài liệu dành cho môi trường phát triển (cơ sở dữ liệu `lad_db`), giả định đã cài đặt xong theo mục "Cài đặt" của
[`README.md`](../README.md) ở thư mục gốc: đã có `.env`, môi trường ảo Python trong `backend/venv`, `node_modules` của frontend và đã chạy
`alembic upgrade head`. Muốn chạy demo trên cơ sở dữ liệu riêng chỉ bằng một lệnh, dùng `demo\start.ps1` ([`demo-guide.md`](demo-guide.md)).
Kiến trúc hệ thống: [`architecture.md`](architecture.md).

Cần hai cửa sổ terminal (PowerShell hoặc Git Bash): một cho backend, một cho frontend.

## 1. Khởi động PostgreSQL và Redis

Mở Docker Desktop và chờ khởi động xong, sau đó tại thư mục gốc của repo:

```bash
docker compose up -d
docker ps
```

Hai container `lad_postgres` và `lad_redis` phải ở trạng thái `healthy`. Nếu `docker compose` báo lỗi kết nối thì Docker Desktop chưa
khởi động xong, chờ thêm rồi chạy lại.

## 2. Chạy backend (terminal 1)

```bash
cd backend
venv\Scripts\activate
uvicorn app.main:app --reload --port 8000 --no-proxy-headers
```

Kiểm tra: `http://localhost:8000/health` phải trả `{"status":"ok","database":"connected"}`. Tài liệu API tự sinh ở
`http://localhost:8000/docs`. Giữ terminal này chạy trong suốt thời gian dùng hệ thống.

## 3. Chạy frontend (terminal 2)

```bash
cd frontend
npm run dev
```

Frontend chạy ở `http://localhost:5173`.

## 4. Đăng nhập web app mẫu

Web app mẫu ở `http://localhost:5173/login`. Dữ liệu mẫu (mục 6) tạo các tài khoản `user001` đến `user025` với mật khẩu chung
`Demo@12345`. Các tài khoản `user101`-`user140` là dữ liệu huấn luyện mô hình địa lý-thời gian (mục 7), không dùng để đăng nhập thử.

Đăng nhập đúng sẽ chuyển sang trang `/dashboard` của web app mẫu; đây không phải dashboard giám sát.

## 5. Vào dashboard giám sát

Khu quản trị yêu cầu tài khoản quản trị riêng, tách biệt hoàn toàn với tài khoản web app mẫu. Tạo tài khoản quản trị:

```bash
cd backend
venv\Scripts\activate
python -m scripts.create_admin --username admin --password "<mật khẩu quản trị>"
```

Đăng nhập tại `http://localhost:5173/admin/login`, hệ thống chuyển sang dashboard giám sát. Góc trên bên phải hiện "real-time" khi
WebSocket đã kết nối; cảnh báo mới hiện thông báo và cập nhật bảng, biểu đồ ngay mà không cần tải lại trang.

Ngoài dashboard, khu quản trị còn có các trang Chiến dịch (gom nhiều tài khoản bị tấn công từ cùng hạ tầng), Luật (bật/tắt và chỉnh tham
số 24 luật khi hệ thống đang chạy) và Hồ sơ rủi ro của từng tài khoản. Thông tin sức khoẻ mô hình chỉ có qua API `GET /model-health`
([`api-contract.md`](api-contract.md)).

## 6. Sinh lại dữ liệu mẫu (tuỳ chọn)

Chạy khi thiết lập máy mới hoặc muốn làm mới dữ liệu. Script sinh lại 25 tài khoản `user001`-`user025` với 60 ngày lịch sử, có chèn các ca
bất thường về giờ và vị trí; nhãn được lưu riêng ở `backend/ml/data/labels.csv` để không lọt vào dữ liệu mà bộ phát hiện đọc.

```bash
cd backend
venv\Scripts\activate
python -m scripts.generate_labeled_anomalies --reset
```

Script `scripts.generate_historical_data` sinh bộ lịch sử đơn giản hơn (khoảng 20 tài khoản, mỗi tài khoản có giờ và vị trí đăng nhập
quen thuộc). Phân bố giờ đăng nhập theo tài khoản được vẽ bằng `python -m scripts.plot_login_hour_distribution`, kết quả lưu ở
[`figures/login_hour_distribution.png`](figures/login_hour_distribution.png).

## 7. Huấn luyện lại mô hình địa lý-thời gian (tuỳ chọn)

Mô hình đã huấn luyện có sẵn trong repo (`backend/ml/artifacts/isolation_forest.joblib`, `scaler.joblib`, `meta.json`). Chỉ chạy các lệnh
dưới khi muốn huấn luyện lại; nếu thiếu tệp, hệ thống tự bỏ qua mô hình này mà không lỗi.

```bash
cd backend
venv\Scripts\activate
python -m ml.generate_dataset --reset    # 40 tài khoản (user101-140), 7 kiểu bất thường
python -m ml.extract_features             # trích đặc trưng
python -m ml.train                        # huấn luyện 3 mô hình -> backend/ml/artifacts/
python -m ml.evaluate                     # (tuỳ chọn) xuất lại biểu đồ so sánh vào docs/figures/
```

Phương pháp và kết quả: [`ml-geo-model.md#danh-gia`](ml-geo-model.md#danh-gia).

## 8. Huấn luyện lại mô hình `hybrid_cp2` (tuỳ chọn)

`POST /login` chấm điểm rủi ro bằng mô hình `hybrid_cp2`, huấn luyện trên bộ dữ liệu học thuật RBA ([`model-card-rba.md`](model-card-rba.md)).
Tệp `backend/ml/artifacts/rba/hybrid_cp2.joblib` có sẵn trong repo. Chỉ cần huấn luyện lại khi đổi đặc trưng (log backend báo
`chưa có artifact ...` hoặc chữ ký đặc trưng không khớp):

```bash
cd backend
venv\Scripts\activate
python -m ml.check_env                # kiểm tra đã có rba-dataset.zip (rba-data-card.md mục 7)
python -m ml.rba.selection all        # khoảng 15-20 phút: chọn đặc trưng và huấn luyện hybrid_cp2
```

Nếu thiếu tệp mô hình, `hybrid_runtime.py` chuyển sang hồ sơ dự phòng chỉ dùng luật và danh tiếng IP, hệ thống vẫn phát hiện được nhưng
recall thấp hơn số đo trong [`ml-rba-evaluation.md#ket-qua`](ml-rba-evaluation.md#ket-qua). Không cần bước nạp riêng: mô hình tự đăng ký vào bảng
`model_registry` ở lần khởi động backend kế tiếp. Toàn bộ quy trình tái lập số đo: [`reproduction-guide.md`](reproduction-guide.md).

## 9. Chạy kịch bản tấn công

Mở dashboard (mục 5) để xem cảnh báo, rồi ở một terminal khác:

```bash
cd attack-sim
"..\backend\venv\Scripts\python.exe" demo_all.py                      # 7 kịch bản, Enter để sang kịch bản tiếp
"..\backend\venv\Scripts\python.exe" brute_force.py --target user011  # hoặc từng script riêng, xem attack-sim/README.md
```

Các script giả lập IP của kẻ tấn công qua header `X-Forwarded-For`, nên cần đặt `TRUST_FORWARDED_FOR=true` trong `.env` rồi khởi động lại
backend. Tuỳ chọn này mặc định tắt và chỉ nên bật khi demo cục bộ; header chỉ được tin khi gửi từ chính máy chạy backend. Nếu không bật,
mọi kịch bản đến từ 127.0.0.1 và cơ chế khoá theo IP sẽ khoá luôn chính máy đang chạy.

Thư viện 9 kịch bản tấn công mô phỏng (IP và ASN thật qua GeoIP, botnet, dò danh sách tài khoản, kẻ tấn công tinh vi...) chạy qua HTTP
và tự ghi báo cáo:

```bash
cd backend
venv\Scripts\activate
python -m scripts.attack_scenario_runner   # ghi lại docs/attack-scenarios-v2.md
```

Các script mô phỏng khác dùng để khảo sát và lấy số đo, không phải test; mỗi script tự dựng cơ sở dữ liệu và Redis riêng trong bộ nhớ,
không ghi vào dữ liệu phát triển: tương quan cảnh báo và chiến dịch (`scripts.alert_intelligence_sim`), vòng phản hồi và ngưỡng thích
nghi (`scripts.feedback_loop_sim`), phản ứng tự động OTP/khoá (`scripts.automated_response_sim`). Kết quả tương ứng ở
[`alert-intelligence-v2.md`](alert-intelligence-v2.md), [`feedback-loop.md`](feedback-loop.md),
[`automated-response.md`](automated-response.md). Mỗi script mất vài phút; một số dùng dữ liệu ngẫu nhiên không cố định hạt giống nên số
liệu có thể lệch nhẹ giữa các lần chạy.

## 10. Dừng hệ thống

- Backend và frontend: `Ctrl+C` trong terminal tương ứng.
- Docker: `docker compose down` (dữ liệu vẫn được giữ trong volume), hoặc để chạy nền.

## 11. Lỗi thường gặp

| Triệu chứng | Nguyên nhân | Cách sửa |
|---|---|---|
| `uvicorn` báo lỗi bind cổng 8000 | Còn tiến trình cũ | Đóng terminal cũ đang chạy uvicorn, hoặc `netstat -ano \| findstr :8000` rồi `taskkill /F /PID <pid>` |
| Vite báo "Port 5173 is in use" | Còn tiến trình cũ | Đóng terminal cũ hoặc dừng tiến trình theo PID như trên |
| Chữ tiếng Việt lỗi (`UnicodeEncodeError`) khi chạy script Python | Console Windows dùng codepage cp1252 | Các lệnh `python -m scripts...`, `python -m ml...` và script trong `attack-sim/` đã tự đặt UTF-8; script khác: `set PYTHONIOENCODING=utf-8` |
| `docker compose up` báo lỗi kết nối tới Docker | Docker Desktop chưa khởi động xong | Mở Docker Desktop, chờ rồi thử lại |
| Docker Desktop không khởi động, log có "The file cannot be accessed by the system" | Tệp socket cũ còn lại sau lần tắt máy đột ngột | Thoát hẳn Docker Desktop rồi chạy `demo\start.ps1` (script tự dời `%LOCALAPPDATA%\Docker\run` và `%LOCALAPPDATA%\docker-secrets-engine` khi Docker đang tắt) |
| Frontend gọi API bị lỗi CORS | Backend chưa chạy hoặc chạy sai cổng | Chạy backend ở cổng 8000, khớp `VITE_API_BASE_URL` trong `.env` |

## 12. Chạy test

```bash
cd backend
venv\Scripts\activate
pytest -q
```

Test không cần Docker: cơ sở dữ liệu là SQLite trong bộ nhớ và Redis giả lập bằng fakeredis, tách biệt hoàn toàn với dữ liệu phát triển.
Kết quả kiểm thử đã thực hiện: [`testing.md`](testing.md).
