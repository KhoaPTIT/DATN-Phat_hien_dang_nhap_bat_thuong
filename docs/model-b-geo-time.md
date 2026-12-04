# Mô hình B (địa lý-thời gian): dữ liệu từ thư viện tấn công mô phỏng v2

> **Ghi chép theo thời điểm**: mô tả và số đo lúc đó, giữ để truy vết; hệ thống đã thay đổi ở các MR sau (đến). Bản hiện hành: [`architecture.md`](architecture.md) · mục lục tài liệu: [`README.md`](README.md).

> mô hình này là nguồn bằng chứng `ml_geo` của hybrid risk engine (không còn alert `ml_anomaly` riêng), có cổng
> cold-start, và dữ liệu sinh với seed cố định, xem [`geo-model-integration.md`](geo-model-integration.md).

`docs/checklist.md` ghi: "Mô hình B (địa lý-thời gian) chuyển sang cần thư viện kịch bản tấn công
và simulator hiện tại (`ml/generate_dataset.py`) dựa trên DB". "Mô hình B" **không phải một mô hình xây mới**, chính
là tầng 3 đã có (Isolation Forest/LOF/Autoencoder, [`docs/ml-evaluation.md`](ml-evaluation.md)), đặc trưng
[`ml/features.py`](../backend/ml/features.py) (giờ trong ngày, khoảng cách tới "nhà", thiết bị/vị trí mới), đúng phần
"địa lý-thời gian" mà RBA không có (`docs/rba-features.md` mục 5: "Đặc trưng địa lý và giờ trong ngày không có ở đây
vì RBA không hỗ trợ... chúng thuộc mô hình B trên simulator"). bổ sung dữ liệu (2 kiểu bất thường mới, tinh vi
hơn 5 kiểu gốc) và huấn luyện/đánh giá lại, không đổi kiến trúc mô hình.

## Chỉ 2/9 kịch bản trước dịch được sang khuôn dữ liệu tầng 3: vì sao

`ml/features.py` có 9 đặc trưng: `hour_sin/cos`, `day_of_week`, `hour_deviation_from_avg`, `is_new_location`,
`is_new_device`, `minutes_since_last_login`, `logins_last_24h`, `distance_km_from_home`, **không có đặc trưng nào về
IP/ASN cụ thể, số lượng IP/tài khoản khác nhau, hay tốc độ thử sai**. 7/9 kịch bản của
[`ml/attack_scenarios.py`](../backend/ml/attack_scenarios.py) (rải mật khẩu chậm, botnet phân tán, proxy cùng quốc
gia, xoay User-Agent, mô phỏng tinh vi, dò danh sách tài khoản, nhồi thông tin quy mô lớn) đo đúng những tín hiệu tầng
3 không thấy được: dịch chúng thành nhãn tầng 3 sẽ chỉ tạo ra các dòng "trông giống bình thường" về mặt đặc trưng dù
nhãn là "bất thường", không dạy được gì cho mô hình (và có thể làm hỏng việc huấn luyện bằng nhiễu nhãn). Đây là một
Giới hạn phạm VI thật của tầng 3, không phải sơ suất, đã ghi (`model-card-rba.md` mục 3: "phát hiện tấn
công dựa trên địa lý/giờ trong ngày... phần đó thuộc mô hình B").

Chỉ 2 kịch bản có tín hiệu đúng phạm vi geo/time của tầng 3:
- **`dormant_reactivation`**: khoảng cách thời gian cực lớn kể từ lần đăng nhập trước (`minutes_since_last_login`)
  cộng vị trí mới: kiểu bất thường hoàn toàn mới so với 5 kiểu gốc (không kiểu nào dựng riêng tín hiệu
  "im lặng lâu ngày").
- **`impossible_travel_geo`**: tổ hợp thời gian cực ngắn và khoảng cách cực xa cùng lúc kể từ lần trước, khác
  `unusual_location` gốc (không ràng buộc thời gian, có thể xảy ra sau nhiều ngày).

Đã thêm vào [`ml/generate_dataset.py`](../backend/ml/generate_dataset.py) (`_make_dormant_reactivation_anomaly`,
`_make_impossible_travel_geo_anomaly`), chạy lại toàn bộ pipeline (`generate_dataset --reset` → `extract_features` →
`train` → `evaluate`).

## Kết quả: recall theo kiểu bất thường (Isolation Forest, tốt nhất trong 3 mô hình, tập test)

Số của bộ dữ liệu sinh với seed cố định (tái lập được, `python -m ml.evaluate` →
`ml/artifacts/evaluation_geo_by_type.csv`). Hai cột: điểm làm việc đã công bố (gắn cờ 14,2% điểm cao nhất của
tập test) và ngưỡng của chính mô hình: ngưỡng mà luồng thật dùng (trước đây cho alert `ml_anomaly`, là mốc của
nguồn `ml_geo` trong hybrid: [`geo-model-integration.md`](geo-model-integration.md)).

| Kiểu bất thường | Số ca (test) | Recall (điểm đã công bố) | Recall (ngưỡng mô hình = luồng thật) |
|---|---|---|---|
| `dormant_reactivation` (mới) | 13 | **100%** | **100%** |
| `impossible_travel_geo` (mới) | 18 | **55,6%** | **66,7%** |
| `unusual_hour+unusual_location` | 9 | 100% | 100% |
| `unusual_device+unusual_hour` | 5 | 100% | 100% |
| `unusual_device+unusual_location` | 4 | 75% | 75% |
| `unusual_location` | 18 | 72,2% | 77,8% |
| `unusual_hour` | 18 | 72,2% | 94,4% |
| `unusual_device` | 28 | 46,4% | 57,1% |
| `rapid_fire` | 13 | 0% | 0% |
| **Tổng** / báo nhầm | 126 / 435 | 62,7% / 0,2% | 70,6% / 1,6% |

**2 kiểu mới hoạt động tốt**: `dormant_reactivation` bắt được toàn bộ, `impossible_travel_geo` ở mức của
`unusual_location`. Hợp lý: cả hai đều có tín hiệu thời GIAN/KHOẢNG cách cực đoan (khoảng cách giờ/phút rất lớn hoặc rất
nhỏ so với phân phối thường thấy), loại tín hiệu Isolation Forest vốn đã mạnh nhất (`docs/ml-evaluation.md`: yếu nhất ở
`rapid_fire`/`unusual_device` đơn lẻ, mạnh nhất ở tín hiệu đơn giản/cực đoan).

## So sánh "trước/sau": đã có seed, chưa chạy cấu hình đối chứng

Bản của tài liệu này ghi: `ml/generate_dataset.py` **không cố định random seed**, nên số đo giữa hai lần chạy (vd
56,9% recall trên 5 kiểu gốc trong lần chạy so với 78,3%) không so sánh được, nhiều khả năng là dao động
ngẫu nhiên (mẫu 13–62 ca mỗi kiểu), không phải "thêm 2 kiểu mới làm hỏng mô hình". Trong chính lần chạy đó, 2 kiểu
còn có recall cao hơn 5 kiểu gốc (78,1% so với 56,9%).

Đã cố định seed **và** mốc thời gian (`--seed`, `--reference-time`): số trong bảng trên chạy lại ra đúng như vậy. Trên
bộ dữ liệu này, recall theo điểm đã công bố: 5 kiểu gốc 58,9% (56/95), 2 kiểu 74,2% (23/31), cùng xu hướng với lần
chạy (theo ngưỡng mô hình: 67,4% và 80,6%). Phép đối chứng đúng
nghĩa: cùng seed, sinh dữ liệu **có** và **không có** 2 kiểu mới, so 5 kiểu gốc, giờ làm được nhưng **chưa chạy** (không
thuộc phạm vi).

## Giới hạn khác

- Mẫu nhỏ (13-18 ca/kiểu mới trong tập test): đủ để thấy xu hướng, không đủ cho khoảng tin cậy chặt.
- `dormant_reactivation` dùng khoảng cách 35 ngày (không phải 90 ngày như `dormant_account_login` của rule engine,
  ): Tầng 3 không có ngưỡng cứng, chỉ cần lệch rõ so với phân phối khoảng cách thường thấy (~2-3 ngày/lần trên
  90 ngày, 30-55 lần/user) để mô hình học được; không nhằm khớp số của một luật ở tầng khác.
- 7/9 kịch bản không dịch được sang tầng 3 (xem trên): muốn tầng 3 "thấy" được kiểu tấn công đó cần thêm đặc trưng
  mới (IP/ASN, tốc độ) vào `ml/features.py`, về bản chất là làm lại một phần việc RBA (`ml/rba/features.py`) đã làm
  cho tầng khác: không phải việc.
- Chưa vẽ lại ma trận nhầm lẫn/ROC cho riêng 2 kiểu mới (biểu đồ `ml.evaluate` hiện vẫn gộp toàn bộ tập test).
