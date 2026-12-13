# Thư viện kịch bản tấn công mô phỏng

> Báo cáo thực nghiệm theo giai đoạn:
> hiện tại: [`architecture.md`](architecture.md).


- Kết quả dưới đây được đo khi hệ thống còn tầng 1 (luật đếm riêng) và tầng 2 (điểm cộng trọng số). Hai tầng này sau đó đã gộp vào rule
  engine; so sánh trước/sau trên đúng các kịch bản này ở [`architecture-history.md#mot-bo-luat`](architecture-history.md#mot-bo-luat) mục 3. Chạy lại script để có kết
  quả hiện tại.
- Tầng 3 không còn tạo cảnh báo `ml_anomaly` riêng mà trở thành nguồn `ml_geo` của bộ chấm điểm kết hợp. Bộ chạy kịch bản khi đó dựng
  lịch sử nền thiếu bảng thiết bị/vị trí quen, nên nhận xét "`ml_anomaly` gần như luôn báo" bên dưới một phần do chính bộ chạy; lỗi đã
  được sửa và đo lại trước/sau ở [`ml-geo-model.md#nguon-ml-geo`](ml-geo-model.md#nguon-ml-geo) mục 5-6.

Thư viện gồm 9 kịch bản, mỗi kịch bản được chỉnh tham số để vượt hẳn ngưỡng của một luật cụ thể ([`rule-catalog.md`](rule-catalog.md)) và
chạy qua pipeline của hệ thống (rule engine, bộ chấm điểm kết hợp, mô hình `hybrid_cp2`). Mã: [`ml/attack_scenarios.py`](../backend/ml/attack_scenarios.py)
(đặc tả) và [`scripts/attack_scenario_runner.py`](../backend/scripts/attack_scenario_runner.py) (chạy và đo). Mỗi kịch bản chạy đúng 1 lần
vì các kịch bản là tất định, không có nguồn ngẫu nhiên để lấy trung bình.

## Kết quả chính

- 7/8 kịch bản được kỳ vọng phát hiện đã thực sự có cảnh báo.
- Bỏ sót ngoài dự kiến (không tính kịch bản `targeted_mimic` cố ý khó): dò danh sách tài khoản.

## Bảng kết quả

| Kịch bản | Luật nhắm tới | Phát hiện | Bước phát hiện | Số cảnh báo | Cơ chế |
|---|---|---|---|---|---|
| Rải mật khẩu chậm | `password_spray_slow` | Có | 1/18 | 18 | ml_anomaly |
| Botnet phân tán vào một tài khoản | `distributed_bruteforce` | Có | 1/8 | 11 | impossible_travel; ml_anomaly |
| Proxy cùng quốc gia, khác nhà mạng | `rare_network_login` | Có | 1/1 | 1 | ml_anomaly |
| Xoay User-Agent | `ua_rotation` | Có | 1/9 | 19 | brute_force; high_risk_score; ml_anomaly |
| Tài khoản ngủ đông đăng nhập lại | `dormant_account_login` | Có | 1/1 | 2 | hybrid_risk (rule=datacenter_ip); ml_anomaly |
| Mô phỏng tinh vi (Targeted mimic) | `hybrid_ml` | Có | 1/1 | 2 | hybrid_risk (chỉ ML, không luật nào khớp); ml_anomaly |
| Dò danh sách tài khoản | `username_enumeration` | Không | - | 0 | - |
| Nhồi thông tin đăng nhập quy mô lớn | `credential_stuffing` | Có | 10/16 | 13 | credential_stuffing; hybrid_risk (rule=credential_stuffing) |
| Di chuyển bất khả thi | `impossible_travel` | Có | 1/2 | 4 | hybrid_risk (rule=impossible_travel); impossible_travel; ml_anomaly |

## Diễn giải

- "Bước phát hiện" là vị trí (tính từ 1) trong chuỗi tấn công, không tính các lần đăng nhập nền dựng lịch sử quen trước đó, mà tại đó
  cảnh báo xuất hiện lần đầu. Không dùng đơn vị giây vì tốc độ demo không phản ánh tốc độ tấn công thật.
- `ml_anomaly` (tầng 3) gần như luôn xuất hiện, kể cả khi lần đăng nhập khớp hệt thói quen đã dựng: một đối chứng riêng (tài khoản có
  10-35 lần đăng nhập nền giống hệt nhau) cho thấy lần tiếp theo cùng IP/User-Agent/giờ vẫn bị báo. Mô hình tầng 3 được huấn luyện toàn
  cục trên user101-140 và không huấn luyện lại cho tài khoản mới trong kịch bản, nên một tài khoản mới có thể "trông lạ" so với phân bố đã
  học. Vì vậy cột "Cơ chế" không coi `ml_anomaly` là bằng chứng phát hiện đúng kiểu tấn công; chỉ các cơ chế còn lại (luật cụ thể,
  `hybrid_risk` có `rule=`) mới phản ánh tín hiệu đặc trưng của kịch bản.
- Lỗi phát hiện khi dựng lịch sử nền: các dòng lịch sử được ghi thẳng vào `LoginEvent` (không qua pipeline) mà thiếu `device_fingerprint`
  và GeoIP (`country`, `city`, `latitude`, `longitude`), giống cách `scripts/alert_intelligence_sim.py::_seed_history` làm khi đó, khiến mọi
  dòng nền trông như thiết bị/vị trí chưa từng thấy và làm sai lệch `is_new_device`/`is_new_location` của tầng 3. Đã sửa trong
  `_insert_baseline()` (tính GeoIP và `compute_device_fingerprint` như pipeline).
- `rare_network_login` một mình không đủ tạo cảnh báo: kịch bản `same_country_proxy` (cùng nước, cùng thiết bị, chỉ đổi ASN) chỉ còn
  `ml_anomaly`; trọng số hiệu chỉnh của luật này khi đó (2,6%, `app/detection/hybrid/profiles/rba_calibrated.json`) không đủ vượt ngưỡng
  `alert_at=32`. Để luật ở chế độ `shadow` là hợp lý: đây là tín hiệu yếu, cần tín hiệu khác xác nhận.
- `distributed_bruteforce` khi đó có trọng số hiệu chỉnh 0,0 (mẫu val chỉ 2 dòng), tức không đóng góp vào điểm dù khớp rõ. Kịch bản
  `distributed_botnet` vẫn bị phát hiện nhưng qua `impossible_travel` (tầng 1), do các IP botnet được chọn cách xa nhau về địa lý. Một
  botnet dùng hạ tầng cùng khu vực nhiều khả năng sẽ không bị bắt qua đường này (xem Giới hạn).
- `username_enumeration` (trọng số mặc định 0,05, chưa hiệu chỉnh) không tạo cảnh báo dù vượt hẳn ngưỡng riêng của luật (10 tên so với
  ngưỡng 8), và không có luật tầng 1 nào dự phòng cho hành vi dò danh sách tài khoản. Đây là bỏ sót thật ở thời điểm đo; trọng số của các
  luật này được hiệu chỉnh lại sau đó ([`calibration.md#trong-so-luat`](calibration.md#trong-so-luat)).
- `targeted_mimic` được thiết kế khó: không luật nào có lý do khớp, chỉ còn tín hiệu học máy yếu. Kịch bản bị gắn cờ (qua `ml_anomaly` và
  `hybrid_risk` chỉ có học máy), nhưng do nhận xét về `ml_anomaly` ở trên, không thể khẳng định đây là phát hiện đúng kiểu mô phỏng tinh vi
  hay chỉ là hiệu ứng tài khoản mới. Kết quả được ghi nhận là mơ hồ.

## Giới hạn

- Mỗi kịch bản chạy 1 lần với tham số vượt hẳn ngưỡng, không đo độ nhạy ở biên (ví dụ `password_spray_slow` với 15 tài khoản thay vì 18).
- Chưa kiểm chứng biến thể botnet cùng khu vực địa lý cho `distributed_botnet` ở thời điểm này; về sau biến thể này được đo trên bộ kịch
  bản có nhãn ([`calibration.md#mo-rong-1`](calibration.md#mo-rong-1)).
- `ml_anomaly` (tầng 3) báo gần như mọi tài khoản mới bất kể có tấn công hay không, làm giảm giá trị của cột "Cơ chế" ở những kịch bản chỉ
  có `ml_anomaly`. Muốn đo chính xác cần tài khoản có lịch sử dài bằng hoặc hơn phạm vi huấn luyện của tầng 3 (30-55 lần đăng nhập mỗi
  tài khoản), hoặc hiệu chỉnh lại ngưỡng của tầng 3.
- IP công khai là IP thật (GeoIP/ASN thật) nhưng không phải hạ tầng tấn công thật; hành vi tấn công là dàn dựng.
- Mỗi kịch bản chỉ dùng 1 tài khoản nạn nhân mẫu, không đo trên nhiều hồ sơ lịch sử khác nhau.
- Dữ liệu dùng cho mô hình địa lý-thời gian: [`ml-geo-model.md#kieu-bat-thuong-bo-sung`](ml-geo-model.md#kieu-bat-thuong-bo-sung).
