# Kiểm thử và nghiệm thu

Tài liệu tổng hợp kết quả kiểm thử hệ thống: kiểm thử tự động, kiểm thử đầu-cuối trên trình duyệt, hiệu năng và chạy dài. Khả năng
phát hiện theo từng hành vi tấn công được trình bày riêng trong [`behavior-coverage-matrix.md`](behavior-coverage-matrix.md); kết quả
chạy các kịch bản tấn công mô phỏng qua HTTP nằm trong [`attack-scenarios-v2.md`](attack-scenarios-v2.md) và
[`automated-response.md`](automated-response.md).

## 1. Môi trường nghiệm thu

Máy phát triển Windows 11, PostgreSQL 16 và Redis 7 chạy bằng Docker, backend uvicorn một tiến trình. Mọi phép đo trên hệ thống chạy
thật dùng một bản sao cơ sở dữ liệu tạm (`lad_bench`, khôi phục từ cơ sở dữ liệu phát triển) và Redis db 1, xoá sau khi đo, nên cơ sở
dữ liệu phát triển không bị ghi thêm. Tài khoản quản trị dùng để thử được tạo riêng trong bản sao.

## 2. Kiểm thử tự động

Ở đợt nghiệm thu, 900/900 test qua (`pytest`, SQLite và fakeredis, không cần Docker). Độ phủ đo bằng `pytest --cov` (coverage 7.16):

| Phần | Dòng được chạy / tổng | Độ phủ |
|---|---|---|
| `app/`: router, cấu hình, bảo mật | 1.125 / 1.150 | 97,8% |
| `app/detection/`: pipeline, ngữ cảnh, gộp điểm, phản ứng | 1.475 / 1.537 | 96,0% |
| `app/detection/engine/`: rule engine | 1.421 / 1.458 | 97,5% |
| `ml/rba/`: dữ liệu RBA, huấn luyện, hiệu chỉnh | 3.605 / 4.126 | 87,4% |
| `ml/corpus/`: bộ dữ liệu có nhãn, đo hành vi | 890 / 1.064 | 83,6% |
| `ml/lanl/`: kiểm chứng LANL | 134 / 204 | 65,7% |
| `ml/` gốc: mô hình địa lý-thời gian (script huấn luyện) | 389 / 783 | 49,7% |
| `scripts/`: công cụ chạy tay (benchmark, mô phỏng, sinh dữ liệu) | 400 / 1.413 | 28,3% |
| Tổng | 9.439 / 11.735 | 80,4% |

Mã chạy khi xử lý đăng nhập (`app/`) được phủ 96-98%. Phần có độ phủ thấp là script dòng lệnh và script huấn luyện chạy một lần, được
kiểm tra gián tiếp qua chính số đo chúng sinh ra. Tệp có độ phủ thấp nhất trong `app/` là `ws_manager.py` (77,8%, nhánh client mất kết
nối giữa lúc gửi) và `geoip.py` (86,6%, nhánh thiếu tệp GeoLite2).

Kiểm tra lỗi tĩnh bằng `ruff check` (nhóm F/E9, cấu hình `backend/ruff.toml`) không còn lỗi sau khi sửa 7 f-string thừa, 5 biến và 1
import không dùng. 14 cảnh báo "hàm bắt biến vòng lặp" đã được xem từng chỗ: hàm được gọi ngay trong vòng lặp nên không phải lỗi.
Frontend: `npm run lint` (oxlint) không lỗi, `npm run build` thành công.

## 3. Kiểm thử đầu-cuối trên trình duyệt

### 3.1. Đợt nghiệm thu

Backend và frontend chạy thật, thao tác qua giao diện (form `/login`, dashboard), tấn công bằng 4 script trong `attack-sim/` gửi HTTP.

| # | Thao tác | Kết quả | Đánh giá |
|---|---|---|---|
| TC1 | Đăng nhập quản trị | Vào dashboard, trạng thái "Real-time" (WebSocket xác thực bằng subprotocol) | Pass |
| TC2 | Form `/login`: `user020` sai mật khẩu 5 lần rồi nhập đúng | Bị yêu cầu OTP; mã sai trả "Mã xác thực không đúng hoặc đã hết hạn"; mã đúng đăng nhập thành công. Dashboard hiện ngay cảnh báo kèm giải thích: "Dò mật khẩu 'user020': 5 lần sai/5 phút", "Đăng nhập thành công 'user020' sau 6 lần sai/10 phút" | Pass |
| TC3 | `brute_force.py` (`user011`, 6 lần sai) | Cảnh báo `brute_force` (chỉ cảnh báo, không khoá, đúng mức tối thiểu của luật) | Pass |
| TC4 | `credential_stuffing.py` (12 tên không tồn tại, một IP) | Cảnh báo `username_enumeration`, IP nguồn bị khoá từ lần thứ 11 (423) | Pass |
| TC5 | `success_after_fail.py` (`user012`, 5 lần sai và 1 lần đúng) | Lần đúng bị yêu cầu OTP (`success_after_failures`) | Pass |
| TC6 | `impossible_travel.py` (`user013`, TP.HCM → Brisbane) | Cảnh báo "Cách 6.566 km chỉ sau 0 phút", khoá; bản đồ vẽ đường nối | Pass |
| TC7 | Bấm "Mở khoá" cho 3 mục đang khoá | Bảng cập nhật ngay, hết khoá | Pass |
| TC8 | Phản hồi "Đúng" trên một cảnh báo | Hiện "Đã xác nhận: đúng" | Pass |
| TC9 | Trang Chiến dịch, Luật, Mô hình, Hồ sơ người dùng | Hiển thị đủ (chiến dịch tự gom theo IP; trang Mô hình lần đầu mất khoảng 5-10 giây để tính độ trôi dữ liệu) | Pass |
| TC10 | Log máy chủ và console trình duyệt suốt phiên | Không lỗi | Pass |

Trang Mô hình sau đó đã được bỏ khỏi giao diện; thông tin sức khoẻ mô hình chỉ còn qua API `GET /model-health`
([`api-contract.md`](api-contract.md)).

Các hành vi cần hạ tầng mạng đặc biệt (Tor, VPN, datacenter, ASN, botnet nhiều IP, đổi User-Agent...) không thao tác được qua giao
diện. Các hành vi này được đo trên bộ kịch bản có nhãn 39 họ ([`behavior-coverage-matrix.md`](behavior-coverage-matrix.md)).

### 3.2. Đợt kiểm thử với kiến trúc ba tầng ban đầu

Đợt này kiểm thử phiên bản đầu của hệ thống, khi việc phát hiện còn chia thành ba tầng: luật đếm trên Redis (tầng 1), điểm rủi ro
cộng theo trọng số (tầng 2) và mô hình địa lý-thời gian (tầng 3). Backend, frontend, PostgreSQL và Redis chạy đồng thời như môi trường
demo, dashboard mở trên trình duyệt, theo dõi cảnh báo qua WebSocket.

| # | Đầu vào (script và tham số) | Kết quả mong đợi | Kết quả thực tế | Đánh giá |
|---|---|---|---|---|
| TC1 | `brute_force.py --target user007` (6 lần sai) | Dashboard hiện cảnh báo `brute_force` ngay khi đạt ngưỡng, không cần tải lại | Cảnh báo `brute_force` xuất hiện qua WebSocket ngay, bảng log cập nhật đủ 6 dòng | Pass |
| TC2 | `credential_stuffing.py --prefix cs_final` (12 tên đăng nhập) | Dashboard hiện cảnh báo `credential_stuffing` | Cảnh báo đúng loại xuất hiện ngay, log hiển thị đủ 12 tên khác nhau | Pass |
| TC3 | `success_after_fail.py --target user008 --correct-password Demo@12345` (4 lần sai và 1 lần đúng) | Điểm rủi ro tăng ở lần cuối (+50), cảnh báo `high_risk_score` | `risk_score=50`, cảnh báo `high_risk_score (medium)` xuất hiện đúng thời điểm | Pass |
| TC4 | `impossible_travel.py --target user009 --password Demo@12345` (IP Mỹ → IP Úc) | Cảnh báo `impossible_travel`, bản đồ vẽ 2 điểm và đường nối | Cảnh báo đúng loại; lần chạy đầu bản đồ trông như trống (lỗi 2 bên dưới) | Pass (sau khi sửa) |
| TC5 | Đăng nhập bình thường | Không tạo cảnh báo nhầm, điểm rủi ro thấp | Đã xác nhận ở các lần kiểm thử trước, không lặp lại; không có báo nhầm | Pass |
| TC6 | Tắt backend giữa phiên rồi khởi động lại | WebSocket tự kết nối lại, không cần tải lại trang | Trạng thái chuyển sang "mất kết nối" rồi tự phục hồi "real-time" vài giây sau khi backend chạy lại | Pass |

Hai lỗi phát hiện trong đợt này, đều đã sửa:

1. Script `impossible_travel.py` dùng IP mẫu `203.0.113.10` thuộc dải TEST-NET (RFC 5737), không có trong GeoLite2-City, nên tra cứu vị
   trí luôn trả `None` và luật không đủ dữ liệu để kích hoạt. Đã đổi sang IP `203.119.101.100` (có toạ độ thật, Brisbane, Úc).
2. Khi hai điểm của đường bay nằm xa khung nhìn mặc định (Việt Nam, zoom 5), điểm đánh dấu và đường nối bị vẽ ngoài khung, trông như
   bản đồ không vẽ gì. `MapPanel.jsx` đã thêm `FitBoundsOnChange` để bản đồ tự thu phóng cho thấy đủ hai điểm.

Kiểm tra chạy liên tục: gọi `GET /health` mỗi phút trong 16 phút (05:27:50 → 05:42:55 UTC), 16/16 lần trả 200, không tiến trình nào phải
khởi động lại:

```
05:27:50 health=200   05:32:52 health=200   05:37:53 health=200   05:41:55 health=200
05:28:50 health=200   05:33:52 health=200   05:38:54 health=200   05:42:55 health=200
05:29:51 health=200   05:34:52 health=200   05:39:54 health=200
05:30:51 health=200   05:35:53 health=200   05:40:54 health=200
05:31:51 health=200   05:36:53 health=200
DONE: đã chạy đủ 16 phút không lỗi
```

Trong khoảng thời gian này đã chạy đủ 4 kịch bản tấn công TC1-TC4 và thao tác trên dashboard mà không phát sinh lỗi; `docker ps` cho
thấy PostgreSQL và Redis giữ trạng thái `healthy` suốt phiên.

### 3.3. Đợt kiểm thử sau khi bổ sung mô hình học máy và phản ứng tự động

Đợt này bổ sung cho đợt 3.2, phủ các chức năng mới: chấm điểm kết hợp luật và mô hình, giải thích cảnh báo, khoá tự động và mở khoá, các
trang quản trị mới (Chiến dịch, Luật, Sức khoẻ mô hình, Hồ sơ người dùng) và phản hồi của quản trị viên. Mọi log và cảnh báo do chính
phiên kiểm thử tạo ra trên cơ sở dữ liệu phát triển, thao tác hoàn toàn qua giao diện.

| # | Thao tác qua giao diện | Kết quả mong đợi | Kết quả thực tế | Đánh giá |
|---|---|---|---|---|
| TC1 | 5 lần sai mật khẩu và 1 lần đúng, tài khoản `user020`, qua form `/login` | `brute_force` và bộ chấm điểm đề xuất `lock`, tài khoản bị khoá tự động, frontend hiện thông báo khoá | Cảnh báo `high_risk_score (Dò mật khẩu)` và `hybrid_risk (high, 81 điểm, đề xuất 'lock')` xuất hiện ngay; response `423`, frontend hiện "Tài khoản hoặc nguồn đăng nhập đang tạm khoá do hoạt động bất thường" | Pass |
| TC2 | Xem giải thích cảnh báo `hybrid_risk` của TC1 | Tối đa 3 yếu tố, câu tiếng Việt, có phần trăm đóng góp | "Hybrid risk engine: điểm 81/100, đề xuất 'lock', mô hình học máy (81%); Đăng nhập thành công 'user020' sau 5 lần sai/10 phút từ 1 IP (0%); Lần đầu thiết bị này (0%)": đúng định dạng, đúng 3 yếu tố, mô hình học máy là yếu tố chính | Pass |
| TC3 | Mở bảng "Khoá tạm & chặn" sau TC1 | Có đúng 1 mục khoá tài khoản `user020`, có nút mở khoá | Mục hiện loại "Tài khoản", giá trị `user020`, lý do "Tự động khoá, mô hình học máy (81%)...", thời điểm hết hạn đúng, nút "Mở khoá" | Pass |
| TC4 | Bấm "Mở khoá" trên mục ở TC3 | Bảng cập nhật ngay, tài khoản đăng nhập lại được | Bảng đổi thành "Không có khoá/chặn nào đang hiệu lực"; đăng nhập lại `user020` qua `/login` thành công | Pass |
| TC5 | Bấm phản hồi "Đúng" trên một cảnh báo `ml_anomaly` | Nút biến mất, thay bằng xác nhận, ghi `audit_log` | Hiện "Đã xác nhận đúng" ngay, không lỗi console | Pass |
| TC6 | Mở `/dashboard/rules` | Danh sách ít nhất 15 luật, mỗi luật có mức độ, mô tả, chế độ, nút Lưu | Hiện đủ nhóm "Danh tiếng hạ tầng" (blocklist, datacenter, Tor, VPN...) với đúng mức độ (HIGH/MEDIUM/LOW) và chế độ mặc định (Bật/Theo dõi) | Pass |
| TC7 | Mở `/dashboard/model-health` | Phiên bản mô hình đang dùng và bảng độ trôi PSI | `hybrid_cp2` đang dùng, `feature_signature=2e54756a441c` (khớp [`model-card-rba.md`](model-card-rba.md)), tức mô hình đã được nạp, không rơi về hồ sơ dự phòng; bảng PSI hiển thị đủ (xem phát hiện 1) | Pass |
| TC8 | Mở `/dashboard/campaigns`, xem chi tiết một chiến dịch | Danh sách và trang chi tiết (dòng thời gian, tài khoản bị nhắm, đồ thị hạ tầng) | Chiến dịch tự gom theo IP nguồn; dòng thời gian đúng thứ tự, danh sách tài khoản bị nhắm và đồ thị hạ tầng hiển thị không lỗi | Pass |
| TC9 | Mở `/dashboard/users/{id}` cho một tài khoản có lịch sử | Ngưỡng rủi ro riêng, thiết bị và quốc gia quen, dòng thời gian cảnh báo | Hiện "Chưa đủ phản hồi, đang dùng ngưỡng NHÓM" (đúng, tài khoản chưa có đủ phản hồi), 2 thiết bị quen đúng User-Agent, 20 cảnh báo gần nhất | Pass |

Không có lỗi ở mức chặn demo; log máy chủ không ghi lỗi nào trong suốt phiên. Hai điểm được ghi nhận:

1. Chỉ số PSI ở trang sức khoẻ mô hình khi đó so log của hệ thống với tập huấn luyện RBA, hai quần thể khác nhau về bản chất, nên mọi đặc
   trưng đều có PSI 8,3-10,6 (ngưỡng thông dụng 0,25) mà không phản ánh sức khoẻ mô hình. Cách tính sau đó đã đổi: độ trôi là cửa sổ 300
   lần thử đầu so với 300 lần gần nhất của chính hệ thống, còn khoảng cách so với RBA được báo riêng
   ([`calibration.md#do-lech-mien`](calibration.md#do-lech-mien) mục 5).
2. `scripts/create_admin.py` báo `UnicodeEncodeError` trên console Windows mặc định ở dòng in kết quả cuối, dù tài khoản quản trị đã được
   tạo. Lỗi này về sau đã được khắc phục chung cho mọi script chạy bằng `python -m` (`backend/app/utils/console.py`).

## 4. Kiểm thử hồi quy khi gộp cảnh báo theo sự cố

Khi chuyển sang mô hình "một sự cố = một cảnh báo" (mô tả ở [`architecture.md`](architecture.md) mục 2), 17 kịch bản tấn công và 3 kịch
bản hợp lệ được chạy lại qua pipeline với cùng mô hình và cùng bộ chạy. Mỗi ô ghi: bước phát hiện đầu tiên · hành động nặng nhất · số
cảnh báo.

| Kịch bản | Trước khi gộp | Sau khi gộp |
|---|---|---|
| Rải mật khẩu chậm (18 tài khoản) | 1/18 · alert · 17 | 1/18 · alert · 17 |
| Botnet phân tán vào một tài khoản | 1/8 · alert · 3 | 1/8 · alert · 1 |
| Proxy cùng quốc gia, khác nhà mạng | 1/1 · alert · 1 | 1/1 · alert · 1 |
| Xoay User-Agent | 1/9 · alert · 2 | 1/9 · alert · 1 |
| Tài khoản ngủ đông đăng nhập lại | 1/1 · alert · 1 | 1/1 · alert · 1 |
| Mô phỏng tinh vi | 1/1 · alert · 1 | 1/1 · alert · 1 |
| Dò danh sách tài khoản | - · allow · 0 | - · allow · 0 |
| Nhồi thông tin quy mô lớn (nhiều tài khoản) | 1/16 · step_up · 13 | 1/16 · step_up · 12 |
| Di chuyển bất khả thi | 2/2 · step_up · 1 | 2/2 · step_up · 1 |
| Bot UA / Tor / datacenter / VPN / thử từ nhiều quốc gia | - · allow · 0 | - · allow · 0 |
| Nhịp thử đều như máy | 5/10 · alert · 1 | 5/10 · alert · 1 |
| Cùng lúc nhiều quốc gia | 2/2 · step_up · 1 | 2/2 · step_up · 1 |
| 5 lần sai và 1 lần đúng (như TC1 ở mục 3.3) | 5/6 · step_up · 1 | 5/6 · step_up · 1 (`success_after_failures`, đủ bằng chứng) |
| Hợp lệ: tài khoản mới / theo thói quen / điện thoại mới ở thành phố khác | 0 / 1 / 1 cảnh báo | 0 / 1 / 1 cảnh báo |

Không kịch bản nào đổi bước phát hiện hay hành động nặng nhất. Tổng số cảnh báo giảm từ 44 xuống 40; mọi tấn công vào một tài khoản
còn đúng một cảnh báo, tấn công nhiều tài khoản vẫn tạo một cảnh báo cho mỗi tài khoản và được gom thành chiến dịch. Các dòng "Dò danh
sách tài khoản" và "Bot UA / Tor / ..." chưa có cảnh báo ở thời điểm này; trọng số của các luật tương ứng được hiệu chỉnh lại sau đó
([`calibration.md#trong-so-luat`](calibration.md#trong-so-luat)).

Thời gian chạy pipeline trong tiến trình (ms, trung vị / p95, 30 lần cho mỗi khối lượng, bỏ 2 lần đầu), trên một bản sao cơ sở dữ liệu
phát triển dùng chung cho cả hai phiên bản, mọi thay đổi được rollback, hai lượt xen kẽ:

| Khối lượng | Trước, lượt 1 | Sau, lượt 1 | Trước, lượt 2 | Sau, lượt 2 |
|---|---|---|---|---|
| alice (lịch sử khoảng 1,4 nghìn lần), IP Việt Nam | 105,6 / 113,7 | 106,9 / 119,1 | 117,3 / 128,9 | 119,1 / 130,6 |
| alice, 127.0.0.1 | 103,8 / 111,4 | 106,9 / 123,2 | 118,0 / 129,4 | 118,0 / 141,0 |
| tài khoản mới, IP Việt Nam | 87,3 / 103,8 | 102,7 / 126,7 | 116,6 / 137,0 | 116,9 / 126,1 |
| dò mật khẩu alice (thất bại, có cảnh báo) | 95,7 / 107,9 | 108,8 / 128,0 | 116,7 / 127,9 | 119,6 / 134,8 |

Chênh lệch giữa hai phiên bản trong cùng lượt là 0-15 ms, nằm trong biên dao động giữa hai lượt (lượt 2 chậm hơn lượt 1 khoảng 12 ms ở
cả hai phiên bản), nên không đo được thay đổi độ trễ. Phần ngoài pipeline (bcrypt khoảng 230 ms) không đổi nên không đo lại qua HTTP.

## 5. Hiệu năng

Đo `POST /login` trên tài khoản mới, trạng thái sạch. Cột đầu là lần đo trước khi bổ sung 8 luật mới và cổng bảo vệ quản trị, cột sau
là lần đo nghiệm thu.

| Phép đo | Lần đo trước | Lần đo nghiệm thu |
|---|---|---|
| Tuần tự 50 lần, trung vị | 319 ms | 311 ms (hai lượt: 310,8 / 311,3) |
| Tuần tự, p95 / max | - | 323-331 / 327-499 ms |
| 10 request đồng thời, 100 lần, trung vị / p95 / max | 542 / 855 / không đo | 448 / 791 / 830 ms |
| Lỗi, timeout | 0 | 0 (150/150 thành công) |

Độ trễ không tăng sau khi thêm luật; bcrypt (khoảng 210 ms) chiếm phần lớn thời gian. Quá trình đo và tối ưu chi tiết:
[`performance.md`](performance.md).

## 6. Chạy dài (soak test)

Một request mỗi giây, luân phiên 25 tài khoản demo, 10% sai mật khẩu, máy chủ tạm, đo bộ nhớ tiến trình máy chủ mỗi 10 giây. Số liệu
từng cửa sổ 2 phút: [`soak-test.md`](soak-test.md).

| Chỉ số | Lần chạy 12 phút | Lần chạy 60 phút |
|---|---|---|
| Đăng nhập / `/health` | 691 / 69 | 3.599 / 359 |
| Lỗi, timeout | 1 timeout | 0 |
| Bộ nhớ máy chủ | không đo | 290 MB → 211 MB (không rò rỉ) |
| Độ trễ trung vị | 568-715 ms | 311-329 ms (16 phút đầu), khoảng 560-575 ms sau đó |

Bước nhảy độ trễ ở phút 16 do chính cơ chế phát hiện chứ không phải suy giảm hiệu năng. Mỗi tài khoản đăng nhập khoảng 22 lần/10 phút
suốt một giờ nên khớp luật `success_burst`; tỉ lệ bị yêu cầu OTP tăng dần tới khoảng 90%, và mỗi lần yêu cầu OTP thêm một lần bcrypt
(khoảng 230 ms) để băm mã, nên trung vị nhảy đúng lúc tỉ lệ này vượt 50%. Không lần nào bị khoá. Cách băm này là của thời điểm đo; mã
OTP hiện được băm bằng HMAC-SHA256 ([`db-schema.md`](db-schema.md), bảng `otp_challenges`). Muốn đo riêng hiệu năng nền tảng cần
nhiều tài khoản hơn để mỗi tài khoản đăng nhập thưa như người dùng thật.

## 7. Lỗi phát hiện trong đợt nghiệm thu

| # | Mức | Lỗi | Cách sửa |
|---|---|---|---|
| L1 | Chặn demo | Khi đang đăng nhập dashboard, chỉ cần gõ sai mật khẩu ở form `/login` cùng trình duyệt là quản trị viên bị đăng xuất: bộ chặn 401 coi 401 "sai mật khẩu" là token hết hạn, vì frontend gắn token quản trị vào mọi request, kể cả `/login` công khai | Không gắn token cho route công khai; chỉ tự đăng xuất khi chính request bị 401 có mang token. Kiểm tra lại: sai 5 lần, quản trị viên vẫn đăng nhập |
| L2 | Chặn demo | Script `attack-sim` gửi từ 127.0.0.1 (chính máy trình bày) với User-Agent `python-httpx`: bị khoá ngay lần đầu vì "client kịch bản", khoá luôn IP 127.0.0.1 trong 30 phút, sau đó luật `blocked_retry` yêu cầu OTP mọi lần đăng nhập từ máy đó trong 1 giờ | IP kẻ tấn công giả lập qua `X-Forwarded-For` (dải TEST-NET-3), User-Agent trình duyệt làm mặc định, thêm `--tool-ua` khi muốn trình diễn phát hiện công cụ tự động |
| L3 | Trung bình | `success_after_fail.py` chỉ sai 4 lần, dưới ngưỡng 5 của luật | Tăng lên 5 lần |
| L4 | Trung bình | `impossible_travel.py` bắt đầu từ 8.8.8.8 (datacenter Mỹ) nên bị yêu cầu OTP ngay, không tới bước 2 | Bắt đầu từ nhà mạng TP.HCM (14.161.1.1) |
| L5 | Trung bình | Benchmark 50 lần liên tiếp vào một tài khoản khớp luật `success_burst` (≥ 8 lần thành công/10 phút), nên phần lớn phép đo là lần bị khoá trả về nhanh | Thêm `--accounts K` để xoay vòng tài khoản mới; đo trên cơ sở dữ liệu và Redis sạch |
| L6 | Thấp | Soak test và tài liệu cài đặt ghi 30 tài khoản demo trong khi dữ liệu chỉ có `user001-025` | Soak dùng 25 tài khoản, tài liệu đã sửa |
| L7 | Thấp | Soak test không đo bộ nhớ máy chủ; dùng "localhost" (thêm khoảng 2 giây mỗi kết nối mới trên Windows) | Ghi bộ nhớ tiến trình máy chủ (`--server-pid`); dùng 127.0.0.1 |

Trường hợp đã biết nhưng chưa sửa: sau khi quản trị viên mở khoá một sự cố, lần thử tiếp theo được gộp vào cùng sự cố và vẫn bị chấm
"khoá" sẽ bị từ chối (423) nhưng không tạo lại mục khoá, vì sự cố chỉ thực thi lại khi mức hành động tăng. Từng lần thử vẫn bị chặn đúng.

## 8. Giới hạn của kiểm thử

- Độ phủ tổng 80,4% thấp hơn độ phủ của mã xử lý đăng nhập (96-98%) vì phần còn lại chủ yếu là script dòng lệnh và script huấn luyện.
- Hai lỗi chặn demo L1 và L2 chỉ lộ ra khi kiểm thử trên trình duyệt thật (L1 cần dashboard và web app mẫu mở trong cùng trình duyệt),
  bộ test tự động không phát hiện được.
- Tải đã đo: 10 request đồng thời, p95 791 ms, không lỗi, trên một tiến trình uvicorn. Chạy nhiều worker cần thêm Redis pub/sub cho
  WebSocket, chưa thực hiện.
- Hệ thống chưa được thử với lưu lượng tấn công thật ngoài đời; bằng chứng trên dữ liệu tấn công thật duy nhất là kiểm chứng phương pháp
  trên log LANL ([`lanl-validation.md`](lanl-validation.md)).
