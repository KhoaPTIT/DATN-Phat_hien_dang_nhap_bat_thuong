# Mô hình địa lý-thời gian (`ml_geo`)

> Báo cáo thực nghiệm theo giai đoạn: thiết kế và số đo được ghi tại thời điểm thực hiện, hệ thống đã thay đổi sau đó. Mô tả hệ thống
> hiện hành: [`architecture.md`](architecture.md).

Tài liệu gộp phần đánh giá mô hình địa lý-thời gian (tầng 3): so sánh Isolation Forest, LOF, Autoencoder với điểm cộng trọng số tầng 2, hai kiểu bất thường bổ sung, và việc đưa mô hình thành nguồn bằng chứng `ml_geo` của bộ chấm điểm kết hợp.

Các phần:

1. [Đánh giá mô hình địa lý-thời gian (tầng 3)](#danh-gia)
2. [Mô hình địa lý-thời gian (mô hình B): bổ sung kiểu bất thường từ thư viện tấn công mô phỏng](#kieu-bat-thuong-bo-sung)
3. [Mô hình địa lý-thời gian thành nguồn bằng chứng `ml_geo`](#nguon-ml-geo)

<a id="danh-gia"></a>

## Phần 1. Đánh giá mô hình địa lý-thời gian (tầng 3)
Bộ sinh dữ liệu đã được cố định random seed và mốc thời gian; mọi con số dưới đây là của bộ dữ liệu sinh với seed 42 (gồm cả 2 kiểu bất
thường bổ sung `dormant_reactivation` và `impossible_travel_geo`, xem [`ml-geo-model.md#kieu-bat-thuong-bo-sung`](ml-geo-model.md#kieu-bat-thuong-bo-sung)) và chạy lại cho đúng
các con số này (mục 6). Con số cũ 78,3% recall trên 5 kiểu (dữ liệu chưa cố định seed) không tái lập được nên đã được thay.

Trên luồng đăng nhập, Isolation Forest này không còn tạo cảnh báo `ml_anomaly` riêng mà là nguồn bằng chứng `ml_geo` của bộ chấm điểm
kết hợp, có cổng cold-start; cách đổi điểm sang xác suất và số đo trước/sau: [`ml-geo-model.md#nguon-ml-geo`](ml-geo-model.md#nguon-ml-geo).

### Phạm vi và nguyên tắc

Kế hoạch triển khai ban đầu coi học máy là phần tuỳ chọn. Nhóm quyết định đầu tư sâu hơn cho phần này, với nguyên tắc nêu rõ giới hạn của
dữ liệu tự sinh: mọi con số dưới đây đo trên dữ liệu do nhóm tạo ra (`backend/ml/generate_dataset.py`), không phải dữ liệu tấn công
thật. Kết quả là một proof-of-concept có phương pháp đánh giá chặt chẽ (train/test tách theo thời gian, không rò rỉ dữ liệu tương lai, so
sánh với đúng hàm chấm điểm đã chạy trên hệ thống), không phải bằng chứng mô hình phát hiện được tấn công thật ngoài đời.

### 1. Dữ liệu

- 40 tài khoản (`user101`-`user140`), tách biệt hoàn toàn với 25 tài khoản dùng cho demo dashboard (`user001`-`user025`) để không ảnh
  hưởng số liệu đã ghi trước đó.
- 1815 lần đăng nhập thành công, trải trong 90 ngày trước mốc 01/09/2026.
- 7 kiểu bất thường (5 kiểu ban đầu và 2 kiểu địa lý-thời gian), kể cả tổ hợp:

  | Kiểu | Mô tả | Số lượng (toàn tập) |
  |---|---|---|
  | `unusual_hour` | Giờ đăng nhập đối lập hoàn toàn thói quen | 58 |
  | `unusual_location` | Vị trí cách xa nơi ở quen thuộc | 55 |
  | `unusual_device` | Thiết bị (User-Agent) chưa từng thấy | 61 |
  | `rapid_fire` | Nhiều lần đăng nhập dồn dập bất thường (vài chục giây/lần) | 47 |
  | kết hợp (`unusual_device+unusual_hour`, `unusual_hour+unusual_location`, `unusual_device+unusual_location`) | 2 tín hiệu cùng lúc, ca khó nhất | 52 |
  | `dormant_reactivation` | Im lặng lâu ngày rồi đăng nhập từ vị trí mới | 13 |
  | `impossible_travel_geo` | Thời gian cực ngắn và khoảng cách cực xa so với lần trước | 18 |

- Tỉ lệ 83,3% bình thường / 16,7% bất thường (304 ca), nằm trong khoảng 80-90% bình thường của kế hoạch triển khai
  ([`api-contract.md`](api-contract.md) mục 5).
- Mỗi tài khoản có 1-2 thiết bị quen (User-Agent thật của trình duyệt/thiết bị di động phổ biến) thay vì một chuỗi cố định như dữ liệu ban
  đầu; điều này cần thiết để đặc trưng "thiết bị lạ" có ý nghĩa.

### 2. Đặc trưng

9 đặc trưng, tính trong [`backend/ml/features.py`](../backend/ml/features.py), chống rò rỉ dữ liệu tương lai bằng cách xử lý tuần tự theo
thời gian và chỉ dùng lịch sử trước thời điểm đăng nhập đang xét (kiểm tra bằng unit test `test_ml_features.py`):

| Đặc trưng | Ý nghĩa |
|---|---|
| `hour_sin`, `hour_cos` | Giờ đăng nhập (mã hoá vòng tròn, 23h và 1h gần nhau) |
| `day_of_week` | Thứ trong tuần |
| `hour_deviation_from_avg` | Lệch bao nhiêu giờ so với giờ trung bình của tài khoản (khoảng cách vòng tròn) |
| `is_new_location` | Vị trí chưa từng thấy |
| `is_new_device` | Thiết bị chưa từng thấy |
| `minutes_since_last_login` | Bao lâu kể từ lần đăng nhập trước |
| `logins_last_24h` | Số lần đăng nhập trong 24 giờ qua (nhắm tới `rapid_fire`) |
| `distance_km_from_home` | Khoảng cách tới vị trí quen thuộc nhất |

Phần lớn đặc trưng dùng lại tín hiệu đã có ở tầng 2 ([`app/detection/baseline.py`](../backend/app/detection/baseline.py),
[`app/utils/geo.py`](../backend/app/utils/geo.py)). Khác biệt cốt lõi không nằm ở việc học máy thấy nhiều tín hiệu hơn, mà ở chỗ tầng 2 gán
trọng số thủ công cố định (lệch giờ +20, vị trí lạ +30..., [`api-contract.md`](api-contract.md) mục 5), còn tầng 3 để mô hình tự học cách
kết hợp các tín hiệu (kể cả quan hệ phi tuyến) từ dữ liệu.

### 3. Phương pháp đánh giá

- Chia train/test theo thời gian, riêng cho từng tài khoản (70% đầu cho train, 30% cuối cho test); không xáo trộn ngẫu nhiên như
  `train_test_split()` mặc định vì sẽ làm lẫn thông tin tương lai vào tập train.
- 3 mô hình học máy (scikit-learn):
  - Isolation Forest: học trên toàn bộ tập train (kể cả lẫn một ít bất thường, đúng bản chất không giám sát).
  - Local Outlier Factor (novelty detection): chỉ học trên phần được xác nhận bình thường của tập train.
  - Autoencoder (mạng MLP thắt cổ chai 9→6→3→6→9): chỉ học tái tạo dữ liệu bình thường, dùng lỗi tái tạo (MSE) làm điểm bất thường.
- So sánh với tầng 2: không viết lại một bản song song mà gọi thẳng `compute_risk_score()` (hàm đã chạy trên hệ thống, được chuyển nguyên
  văn sang [`ml/tier2_baseline.py`](../backend/ml/tier2_baseline.py) làm phương pháp đối chứng), dựng `UserBaseline` từ đúng ngữ cảnh lịch
  sử tại thời điểm đó. Nhờ vậy so sánh được thực hiện trên đúng công thức đã chạy.

### 4. Kết quả

Tập test: 561 lần đăng nhập (30% cuối của từng tài khoản), 126 bất thường. Ngưỡng của 3 mô hình học máy: gắn cờ đúng tỉ lệ `contamination`
(14,2%, ước lượng từ tập train) điểm cao nhất, gọi là "điểm làm việc đã công bố".

| Phương pháp | Precision | Recall | F1 | ROC-AUC | TP | FP | FN | TN |
|---|---|---|---|---|---|---|---|---|
| Tầng 2 (behavioral, ngưỡng 40) | **1.000** | 0.063 | 0.119 | 0.758 | 8 | 0 | 118 | 435 |
| Isolation Forest | 0.988 | 0.627 | **0.767** | **0.942** | 79 | 1 | 47 | 434 |
| Local Outlier Factor | 0.975 | 0.619 | 0.757 | 0.940 | 78 | 2 | 48 | 433 |
| Autoencoder | 0.607 | **0.881** | 0.718 | 0.929 | 111 | 72 | 15 | 363 |

Giá trị in đậm là giá trị tốt nhất của mỗi cột chỉ số. Biểu đồ: [`ml-confusion-matrices.png`](figures/ml-confusion-matrices.png),
[`ml-roc-curves.png`](figures/ml-roc-curves.png), [`ml-feature-importance.png`](figures/ml-feature-importance.png).

Trên luồng đăng nhập, Isolation Forest dùng ngưỡng của chính mô hình (`offset_`) chứ không dùng điểm làm việc trên: recall 70,6%, báo
nhầm 1,6% trên cùng tập test; số liệu theo từng kiểu ở [`ml-geo-model.md#nguon-ml-geo`](ml-geo-model.md#nguon-ml-geo) mục 5.

#### Tầng 2 gần như không phát hiện được

Tầng 2 chỉ bắt được 8/126 ca bất thường trong tập test (recall 6,3%), dù không có báo động giả nào (precision 100%). Theo từng kiểu bất
thường:

| Kiểu bất thường | Số ca (test) | Recall tầng 2 | Recall Isolation Forest |
|---|---|---|---|
| `unusual_hour` | 18 | 0% | 72% |
| `unusual_location` | 18 | 0% | 72% |
| `unusual_device` | 28 | 0% (không có trọng số cho loại này) | 46% |
| `rapid_fire` | 13 | 0% (không có trọng số cho loại này) | 0% |
| `unusual_hour+unusual_location` | 9 | 67% | 100% |
| kết hợp có `unusual_device` | 9 | 0% | 89% |
| `dormant_reactivation` | 13 | 15% | 100% |
| `impossible_travel_geo` | 18 | 0% | 56% |

Nguyên nhân:

1. Tầng 2 không có trọng số cho `unusual_device` và `rapid_fire`. `compute_risk_score()` chỉ tính 4 yếu tố theo kế hoạch ban đầu: lệch
   giờ, vị trí lạ, sai liên tiếp, thành công sau chuỗi sai. Hai kiểu bất thường thiết bị lạ và tốc độ bất thường về thiết kế không thể bị
   tầng 2 bắt được; đây là lý do cần tầng 3.
2. Baseline giờ bị "pha loãng" theo thời gian: `avg_login_hour`/`stddev_login_hour` được tính lại từ mọi lần đăng nhập thành công
   (`update_baseline_after_successful_login()`), kể cả những lần đã là bất thường. Khi có nhiều ca `unusual_hour` liên tiếp,
   `stddev_login_hour` bị kéo giãn, khiến ngưỡng `2.5 × stddev` ngày càng khó vượt qua. Đây là hạn chế của tầng 2 khi chạy thật, không chỉ
   trong đánh giá này; hướng cải thiện là dùng median/IQR thay cho mean/stddev, hoặc loại các lần đã bị gắn cờ rủi ro cao khỏi việc cập
   nhật baseline.
3. Ngưỡng cố định 40 điểm không thích ứng: đường ROC của tầng 2 vẫn đạt AUC 0.758 (cao hơn ngẫu nhiên đáng kể), tức điểm số đúng hướng (ca
   bất thường có xu hướng điểm cao hơn), nhưng ngưỡng 40 quá cao so với phân bố điểm thực tế nên hầu hết không vượt qua. Các mô hình học
   máy chọn ngưỡng theo phân vị của chính phân bố dữ liệu (tham số `contamination`) nên thích ứng tốt hơn.

#### Mức quan trọng của đặc trưng (Isolation Forest, permutation importance)

Xếp hạng theo mức giảm ROC-AUC khi xáo trộn từng đặc trưng: `distance_km_from_home` (0,079) > `is_new_device` (0,067) >
`hour_deviation_from_avg` (0,032) > `is_new_location` (0,024) > `logins_last_24h` ≈ `minutes_since_last_login` (0,015-0,016) > 3 đặc trưng
còn lại gần như không đóng góp (`day_of_week` gần như nhiễu).

`is_new_device` đứng thứ 2 dù đặc trưng này không tồn tại ở tầng 2. Điều đó cho thấy việc mở rộng đặc trưng, chứ không chỉ đổi thuật toán,
là yếu tố chính khiến tầng 3 phát hiện tốt hơn tầng 2. Ở phiên bản dữ liệu chưa có 2 kiểu địa lý-thời gian, độ lệch giờ đứng đầu; thêm
`dormant_reactivation` và `impossible_travel_geo` đưa khoảng cách tới nhà lên đầu.

### 5. Giới hạn

- Dữ liệu tự sinh, không phải tấn công thật. Ranh giới "bất thường" do chính script sinh dữ liệu định nghĩa, nên về bản chất mô hình học
  lại đúng logic đó. Số liệu tốt không chứng minh hệ thống phát hiện được tấn công thật ngoài đời, chỉ cho thấy quy trình đánh giá đúng
  phương pháp (không rò rỉ dữ liệu, so sánh công bằng, tái lập được).
- Isolation Forest yếu nhất ở `rapid_fire` (0%) và `unusual_device` đơn lẻ (46%). `rapid_fire` chỉ được thể hiện qua `logins_last_24h`,
  còn ở 8 đặc trưng khác một lần đăng nhập dồn dập vẫn rất giống bình thường; việc phát hiện kiểu này được giao cho luật tốc độ thay vì cố
  ép mô hình.
- Precision của Autoencoder thấp (60,7%): nhiều báo động giả nhất trong 3 mô hình (72 ca) dù recall cao nhất. Kiến trúc mạng nhỏ (phù hợp
  lượng dữ liệu ít), có thể cải thiện bằng thêm dữ liệu train sạch hơn.
- Lần đăng nhập đầu của tài khoản mới luôn là "thiết bị mới + vị trí mới" theo định nghĩa: mô hình gắn cờ 100% đăng nhập bình thường của
  tài khoản chưa có lần thành công nào. Luồng đăng nhập không chấm tài khoản có dưới 5 lần thành công (cổng cold-start).
- Vấn đề baseline của tầng 2 (mục 4, nguyên nhân 2) là hạn chế có thật trong hệ thống khi đó, không riêng bài đánh giá này, và được đưa
  vào hướng phát triển.

### 6. Tái lập kết quả

```bash
cd backend
venv\Scripts\python.exe -m ml.generate_dataset --reset   # sinh dữ liệu (40 tài khoản, seed 42, mốc 01/09/2026)
venv\Scripts\python.exe -m ml.extract_features            # trích đặc trưng, chống rò rỉ dữ liệu
venv\Scripts\python.exe -m ml.train                        # huấn luyện 3 mô hình, độ dốc ml_geo và bảng cold-start
venv\Scripts\python.exe -m ml.evaluate                     # so sánh, xuất biểu đồ và recall theo kiểu
```

Bước sinh dữ liệu cố định random seed và mốc thời gian (`--seed`, `--reference-time`), nên chạy lại cho đúng `features.csv`/`labels.csv` và
đúng các con số ở trên. Có thể đổi seed để kiểm tra độ ổn định của kết luận (tầng 2 gần như không phát hiện được, các mô hình học máy vượt
tầng 2 rõ rệt). `--reset` xoá và sinh lại user101-140 trong cơ sở dữ liệu.

<a id="kieu-bat-thuong-bo-sung"></a>

## Phần 2. Mô hình địa lý-thời gian (mô hình B): bổ sung kiểu bất thường từ thư viện tấn công mô phỏng
Về sau, mô hình này trở thành nguồn bằng chứng `ml_geo` của bộ chấm điểm kết hợp (không còn cảnh báo `ml_anomaly` riêng), có cổng
cold-start, và dữ liệu được sinh với seed cố định ([`ml-geo-model.md#nguon-ml-geo`](ml-geo-model.md#nguon-ml-geo)).

Kế hoạch triển khai ghi: "Mô hình B (địa lý-thời gian) cần thư viện kịch bản tấn công và simulator hiện tại (`ml/generate_dataset.py`)
dựa trên DB". "Mô hình B" không phải một mô hình xây mới mà chính là tầng 3 đã có (Isolation Forest/LOF/Autoencoder,
[`ml-geo-model.md#danh-gia`](ml-geo-model.md#danh-gia)), đặc trưng
[`ml/features.py`](../backend/ml/features.py) (giờ trong ngày, khoảng cách tới "nhà", thiết bị/vị trí mới), đúng phần
"địa lý-thời gian" mà RBA không có ([`rba-features.md`](rba-features.md) mục 5: "Đặc trưng địa lý và giờ trong ngày không có ở đây
vì RBA không hỗ trợ... chúng thuộc mô hình B trên simulator"). Bước này bổ sung dữ liệu (2 kiểu bất thường mới, tinh vi hơn 5 kiểu gốc) và huấn luyện, đánh giá
lại, không đổi kiến trúc mô hình.

### Vì sao chỉ 2/9 kịch bản dịch được sang dữ liệu của tầng 3

`ml/features.py` có 9 đặc trưng: `hour_sin/cos`, `day_of_week`, `hour_deviation_from_avg`, `is_new_location`,
`is_new_device`, `minutes_since_last_login`, `logins_last_24h`, `distance_km_from_home`; không có đặc trưng nào về IP/ASN cụ thể, số lượng
IP/tài khoản khác nhau hay tốc độ thử sai. 7/9 kịch bản của
[`ml/attack_scenarios.py`](../backend/ml/attack_scenarios.py) (rải mật khẩu chậm, botnet phân tán, proxy cùng quốc
gia, xoay User-Agent, mô phỏng tinh vi, dò danh sách tài khoản, nhồi thông tin quy mô lớn) đo đúng những tín hiệu tầng
3 không thấy được: dịch chúng thành nhãn tầng 3 sẽ chỉ tạo ra các dòng "trông giống bình thường" về mặt đặc trưng dù
nhãn là "bất thường", không dạy được gì cho mô hình (và có thể làm hỏng việc huấn luyện bằng nhiễu nhãn). Đây là giới
hạn phạm vi của tầng 3, đã được ghi nhận ([`model-card-rba.md`](model-card-rba.md) mục 1: "phát hiện tấn
công dựa trên địa lý/giờ trong ngày... phần đó thuộc mô hình B").

Chỉ 2 kịch bản có tín hiệu đúng phạm vi geo/time của tầng 3:
- `dormant_reactivation`: khoảng cách thời gian cực lớn kể từ lần đăng nhập trước (`minutes_since_last_login`)
  cộng vị trí mới: kiểu bất thường hoàn toàn mới so với 5 kiểu gốc (không kiểu nào dựng riêng tín hiệu
  "im lặng lâu ngày").
- `impossible_travel_geo`: tổ hợp thời gian cực ngắn và khoảng cách cực xa cùng lúc kể từ lần trước, khác
  `unusual_location` gốc (không ràng buộc thời gian, có thể xảy ra sau nhiều ngày).

Đã thêm vào [`ml/generate_dataset.py`](../backend/ml/generate_dataset.py) (`_make_dormant_reactivation_anomaly`,
`_make_impossible_travel_geo_anomaly`), chạy lại toàn bộ pipeline (`generate_dataset --reset` → `extract_features` →
`train` → `evaluate`).

### Kết quả: recall theo kiểu bất thường (Isolation Forest, tốt nhất trong 3 mô hình, tập test)

Số của bộ dữ liệu sinh với seed cố định (tái lập được, `python -m ml.evaluate` →
`ml/artifacts/evaluation_geo_by_type.csv`). Hai cột: điểm làm việc đã công bố (gắn cờ 14,2% điểm cao nhất của
tập test) và ngưỡng của chính mô hình: ngưỡng mà luồng thật dùng (trước đây cho alert `ml_anomaly`, là mốc của
nguồn `ml_geo` trong hybrid: [`ml-geo-model.md#nguon-ml-geo`](ml-geo-model.md#nguon-ml-geo)).

| Kiểu bất thường | Số ca (test) | Recall (điểm đã công bố) | Recall (ngưỡng mô hình = luồng thật) |
|---|---|---|---|
| `dormant_reactivation` (mới) | 13 | 100% | 100% |
| `impossible_travel_geo` (mới) | 18 | 55,6% | 66,7% |
| `unusual_hour+unusual_location` | 9 | 100% | 100% |
| `unusual_device+unusual_hour` | 5 | 100% | 100% |
| `unusual_device+unusual_location` | 4 | 75% | 75% |
| `unusual_location` | 18 | 72,2% | 77,8% |
| `unusual_hour` | 18 | 72,2% | 94,4% |
| `unusual_device` | 28 | 46,4% | 57,1% |
| `rapid_fire` | 13 | 0% | 0% |
| Tổng / báo nhầm | 126 / 435 | 62,7% / 0,2% | 70,6% / 1,6% |

Hai kiểu mới được phát hiện tốt: `dormant_reactivation` bắt được toàn bộ, `impossible_travel_geo` ở mức của `unusual_location`. Cả hai
đều có tín hiệu thời gian hoặc khoảng cách cực đoan (khoảng cách giờ/phút rất lớn hoặc rất
nhỏ so với phân phối thường thấy), loại tín hiệu Isolation Forest vốn phát hiện tốt nhất ([`ml-geo-model.md#danh-gia`](ml-geo-model.md#danh-gia): yếu nhất ở
`rapid_fire`/`unusual_device` đơn lẻ, mạnh nhất ở tín hiệu đơn giản/cực đoan).

### So sánh trước/sau: đã có seed, chưa chạy cấu hình đối chứng

Bản đầu của tài liệu này ghi nhận: `ml/generate_dataset.py` không cố định random seed, nên số đo giữa hai lần chạy (ví dụ 56,9% recall
trên 5 kiểu gốc ở lần chạy này so với 78,3% ở lần đánh giá đầu) không so sánh được, nhiều khả năng là dao động
ngẫu nhiên (mẫu 13-62 ca mỗi kiểu), không phải "thêm 2 kiểu mới làm hỏng mô hình". Trong chính lần chạy đó, 2 kiểu
còn có recall cao hơn 5 kiểu gốc (78,1% so với 56,9%).

Về sau seed và mốc thời gian đã được cố định (`--seed`, `--reference-time`): số trong bảng trên chạy lại ra đúng như vậy. Trên
bộ dữ liệu này, recall theo điểm đã công bố: 5 kiểu gốc 58,9% (56/95), 2 kiểu 74,2% (23/31), cùng xu hướng với lần chạy
ban đầu (theo ngưỡng mô hình: 67,4% và 80,6%). Phép đối chứng đúng nghĩa (cùng seed, sinh dữ liệu có và không có 2 kiểu mới, so 5 kiểu
gốc) nay đã làm được nhưng chưa được chạy.

### Giới hạn khác

- Mẫu nhỏ (13-18 ca/kiểu mới trong tập test): đủ để thấy xu hướng, không đủ cho khoảng tin cậy chặt.
- `dormant_reactivation` dùng khoảng cách 35 ngày, không phải 90 ngày như luật `dormant_account_login` của rule engine: tầng 3 không có
  ngưỡng cứng, chỉ cần lệch rõ so với phân phối khoảng cách thường thấy (~2-3 ngày/lần trên
  90 ngày, 30-55 lần/user) để mô hình học được; không nhằm khớp số của một luật ở tầng khác.
- 7/9 kịch bản không dịch được sang tầng 3 (xem trên): muốn tầng 3 "thấy" được kiểu tấn công đó cần thêm đặc trưng
  mới (IP/ASN, tốc độ) vào `ml/features.py`, về bản chất là làm lại một phần việc mà đặc trưng RBA (`ml/rba/features.py`) đã làm
  cho mô hình khác, nên không thực hiện.
- Chưa vẽ lại ma trận nhầm lẫn/ROC cho riêng 2 kiểu mới (biểu đồ `ml.evaluate` hiện vẫn gộp toàn bộ tập test).

<a id="nguon-ml-geo"></a>

## Phần 3. Mô hình địa lý-thời gian thành nguồn bằng chứng `ml_geo`
Ba thay đổi về sau, phát hiện khi chuyển sang mô hình "một sự cố = một cảnh báo":

1. Trên luồng thật, đặc trưng `minutes_since_last_login` của mọi lần đăng nhập thành công từng bằng 0 (truy vấn thấy chính lần thử vừa
   ghi). Lỗi đã được sửa và có test so khớp với đặc trưng lúc huấn luyện; số đo trên tập test ở dưới là ngoại tuyến nên không bị ảnh hưởng.
2. Tên họ tấn công "địa lý-thời gian" dài 67 ký tự, vượt độ dài cột 64, khiến PostgreSQL từ chối ghi cảnh báo (lần đăng nhập thành công
   trả 500). Tên đã được rút gọn.
3. Cột `login_events.ml_anomaly_score` đã bị xoá; mô hình không còn được gọi cho tài khoản chưa qua cổng.

Trước thay đổi này, mô hình địa lý-thời gian (tầng 3, Isolation Forest trên 9 đặc trưng giờ/vị trí/thiết bị/khoảng cách,
[`ml-geo-model.md#danh-gia`](ml-geo-model.md#danh-gia), [`ml-geo-model.md#kieu-bat-thuong-bo-sung`](ml-geo-model.md#kieu-bat-thuong-bo-sung)) chạy song song với bộ chấm điểm kết hợp và tự
tạo cảnh báo `ml_anomaly` riêng: một lần đăng nhập có thể ra hai cảnh báo với hai điểm khác nhau, và lần đăng nhập đầu tiên của mọi tài
khoản mới đều bị báo (đã đo ở [`attack-scenarios-v2.md`](attack-scenarios-v2.md)).

Thay đổi: đưa mô hình đó vào bộ chấm điểm làm nguồn bằng chứng thứ hai của nhóm ML, tên `ml_geo`, cạnh mô hình `hybrid_cp2`:

```
biên độ của Isolation Forest ──(cổng cold-start: ≥ 5 lần thành công trước đó)──> geo_probability ──> ml_geo
                                                                                                      │
hybrid_cp2 ──> ml ─────────────────────────────────────────────────────────────── max(ml, ml_geo) ───┤
luật (rule engine v2) ─────────────────────────────────────────────────────────── noisy-OR ──────────┤──> MỘT điểm, MỘT hành động
danh tiếng hạ tầng ───────────────────────────────────────────────────────────────────────────────────┘
```

Mã: [`hybrid/calibration.py`](../backend/app/detection/hybrid/calibration.py) (`geo_probability`, `geo_cap`),
[`hybrid/combine.py`](../backend/app/detection/hybrid/combine.py), [`ml_model.py`](../backend/app/detection/ml_model.py),
[`pipeline.py`](../backend/app/detection/pipeline.py), [`ml/train.py`](../backend/ml/train.py),
[`ml/evaluate.py`](../backend/ml/evaluate.py). Không còn cảnh báo `ml_anomaly` mới. Ở bước này `login_events.ml_anomaly_score` vẫn
được ghi cho mọi lần thử vào tài khoản có thật (kể cả khi bị cổng chặn) để tra cứu; cột này được xoá ở bước sau.

### 1. Dữ liệu tái lập được (seed cố định)

`ml/generate_dataset.py` cố định `random.seed` (`--seed`, mặc định 42) và mốc thời gian (`--reference-time`, mặc
định 01/09/2026: trước đây lấy giờ hiện tại nên `day_of_week` đổi theo ngày chạy). Chạy lại hai lần cho ra
`features.csv` và `labels.csv` giống hệt (đã kiểm). Dữ liệu sinh lại theo seed: 1.815 lần đăng nhập, 304 bất thường (16,7%),
7 kiểu (9 nhãn nếu tính riêng 3 tổ hợp); mọi số đo dưới đây và ở [`ml-geo-model.md#danh-gia`](ml-geo-model.md#danh-gia) là của bộ này. Đây
vẫn là dữ liệu tự sinh, không phải đăng nhập thật.

### 2. Cổng cold-start: không chấm tài khoản có dưới 5 lần thành công

Với một tài khoản mới, "thiết bị mới" và "vị trí mới" đúng theo định nghĩa, mô hình không thể phân biệt người dùng thật với
kẻ tấn công. Đo trên toàn bộ dữ liệu (`ml/train.py`, ghi vào `meta.json`): tỉ lệ đăng nhập bình thường bị mô hình gắn cờ,
theo số lần thành công trước đó của tài khoản:

| Lần thành công trước đó | 0 | 1 | 2 | 3-4 | 5-9 | 10-19 | 20+ |
|---|---|---|---|---|---|---|---|
| Đăng nhập bình thường | 38 | 33 | 34 | 67 | 169 | 342 | 828 |
| Bị gắn cờ | 100% | 24,2% | 2,9% | 4,5% | 2,4% | 0,6% | 0,9% |

Chọn N = 5: từ mức đó báo nhầm về gần mức nền. Cái giá, đo trên cùng dữ liệu: 28/304 ca bất thường (9,2%) nằm trong 5 lần
đầu của tài khoản. Ở vùng đó mô hình bắt 18/28 ca nhưng gắn cờ nhầm 50/172 lần đăng nhập bình thường (độ chính xác 26,5%);
qua cổng: bắt 193/276, nhầm 13/1.339 (độ chính xác 93,7%). Tức là trong vùng cold-start, cờ của mô hình chủ yếu là nhiễu. Tài khoản mới
vẫn được các nguồn khác chấm (`hybrid_cp2`, luật, danh tiếng), ví dụ kịch bản "tài khoản ngủ đông" (chỉ 1 lần thành công trước
đó) vẫn cảnh báo nhờ luật `dormant_account_login`.

Số lần thành công trước đó lấy từ chính lịch sử của ngữ cảnh đăng nhập (`LoginContext.account.n_success`), cùng định
nghĩa với cột `successful_login_count_so_far` lúc train.

### 3. Điểm → xác suất: neo ở ngưỡng của mô hình, độ dốc học từ dữ liệu

`margin` = điểm bất thường − ngưỡng quyết định của chính mô hình (`offset_`; > 0 là bị gắn cờ).

```
ml_geo = min( σ(slope · margin + logit(alert_at/100)),  geo_cap )
```

- Độ dốc (`slope` = 48,22): hồi quy logistic một biến trên biên độ ngoài mẫu (5-fold) của 1.054 dòng train đã qua cổng.
  Nhãn chỉ dùng ở đây và khi đánh giá; Isolation Forest vẫn học không giám sát.
- Mốc: biên độ 0 cho đúng `alert_at/100` (0,32 với hồ sơ RBA). Một mình tầng 3 cảnh báo đúng khi mô hình gắn cờ, như
  `ml_anomaly` trước đây: giữ nguyên điểm làm việc đã đo. Mốc dùng ngưỡng của nhóm, không dùng ngưỡng đã nới riêng của một
  tài khoản, để nới ngưỡng vẫn giảm được cảnh báo do nguồn này gây ra.
- Trần `geo_cap = 1 − (1 − step_up)/(1 − alert)` = 0,382: mức mà cộng noisy-OR với một tín hiệu khác tự nó đủ cảnh
  báo thì vừa chạm `step_up`. Một mình tầng 3 chỉ cảnh báo; thêm một tín hiệu độc lập đáng cảnh báo mới yêu cầu xác thực thêm.

Lý do không dùng thẳng xác suất hiệu chỉnh isotonic (cách thông dụng), đo trên cùng tập test đã qua cổng: tỉ lệ bất thường
của dữ liệu tự sinh (~14%) cao hơn thực tế nhiều, nên xác suất bị thổi phồng, ở ngưỡng `alert` báo nhầm 4,8% (gấp 3 lần
1,6% của ngưỡng mô hình), 47,6% số ca bất thường lên xác suất 1,0, và 3,0% đăng nhập bình thường vượt ngưỡng `lock`. Một mô
hình học trên dữ liệu tự sinh không được tự khoá tài khoản.

### 4. Gộp hai mô hình bằng max, và vì sao trần không đặt sát `step_up`

Bản đầu đặt trần ngay dưới `step_up` (0,57) và gộp `ml_geo` với mọi bằng chứng khác bằng noisy-OR. Đo qua pipeline
thật thì hai vấn đề lộ ra:

1. Đếm một tín hiệu hai lần. `hybrid_cp2` và mô hình địa lý-thời gian cùng thấy "thiết bị mới", "vị trí/quốc gia mới";
   noisy-OR coi chúng độc lập. Ví dụ hợp lệ "khó": tài khoản 20 ngày lịch sử ở Hà Nội đăng nhập bằng điện thoại mới ở
   TP.HCM, `hybrid_cp2` = 0,561, tầng 3 gắn cờ. Bản đầu: 1 − 0,439 × 0,43 = 0,811, tức khoá tài khoản. Bản cuối: max(0,561;
   0,382) = 0,561, tức cảnh báo (như trước thay đổi).
2. Bằng chứng dưới ngưỡng chồng lên nền của `hybrid_cp2`. Mô hình RBA cho mọi IP Việt Nam xác suất nền khoảng 0,20-0,29 (lệch
   phân phối đã biết, được sửa ở [`calibration.md#do-lech-mien`](calibration.md#do-lech-mien)). Với noisy-OR, tầng 3 chỉ cần 4-15% là đẩy một lần đăng nhập bình thường qua ngưỡng cảnh báo.
   Đo trên đăng nhập bình thường của tập test:

   | Nền của `hybrid_cp2` | 0 | 0,10 | 0,20 | 0,29 |
   |---|---|---|---|---|
   | Vượt `alert` nếu gộp noisy-OR | 1,6% | 3,0% | 4,4% | 8,0% |
   | Vượt `alert` nếu gộp max | 1,6% | 1,6% | 1,6% | 1,6% |

Vì vậy nhóm ML lấy max của hai mô hình (coi như phụ thuộc hoàn toàn, cận dưới của "ít nhất một đúng"), rồi mới noisy-OR
với luật và danh tiếng. Mô hình thua vẫn được liệt kê trong phần giải thích của cảnh báo (cùng chiều, dễ hiểu hơn), nhưng không
đổi điểm. Hệ quả có thể kiểm chứng: so với trước thay đổi, không lần đăng nhập nào bị hạ hành động (max ≥ `hybrid_cp2`), và một lần
đăng nhập chỉ bị nâng thêm khi tầng 3 thấy điều mà `hybrid_cp2` không thấy.

### 5. Kết quả đo

Trên tập test của dữ liệu tự sinh (561 lần đăng nhập, 126 bất thường; `python -m ml.evaluate` →
`ml/artifacts/evaluation_geo_by_type.csv`). Mọi dòng test đều đã qua cổng (30% cuối lịch sử của mỗi tài khoản), nên quyết định
cảnh báo của `ml_geo` trùng hoàn toàn với ngưỡng mô hình mà `ml_anomaly` dùng trước đây:

| Kiểu bất thường | Số ca | Điểm đã công bố (top 14,2%) | Ngưỡng mô hình (`ml_anomaly` cũ) | `ml_geo` ≥ alert, qua cổng |
|---|---|---|---|---|
| `dormant_reactivation` | 13 | 100% | 100% | 100% |
| `impossible_travel_geo` | 18 | 55,6% | 66,7% | 66,7% |
| `unusual_hour` | 18 | 72,2% | 94,4% | 94,4% |
| `unusual_location` | 18 | 72,2% | 77,8% | 77,8% |
| `unusual_device` | 28 | 46,4% | 57,1% | 57,1% |
| `rapid_fire` | 13 | 0% | 0% | 0% |
| `unusual_hour+unusual_location` | 9 | 100% | 100% | 100% |
| `unusual_device+unusual_hour` | 5 | 100% | 100% | 100% |
| `unusual_device+unusual_location` | 4 | 75% | 75% | 75% |
| Tổng (recall) | 126 | 62,7% | 70,6% | 70,6% |
| Báo nhầm (435 bình thường) | | 0,2% | 1,6% | 1,6% |

Recall của hai kiểu địa lý-thời gian (`dormant_reactivation`, `impossible_travel_geo`) và mọi kiểu khác giữ nguyên so với cách tầng 3
chạy trên luồng thật trước thay đổi. Cổng chỉ ảnh hưởng 5 lần đầu của tài khoản (mục 2). Cột "điểm đã công bố" là cách đếm của
[`ml-geo-model.md#danh-gia`](ml-geo-model.md#danh-gia) (gắn cờ đúng 14,2% điểm cao nhất của tập test), chặt hơn ngưỡng mô hình mà luồng thật dùng; hai
con số này vốn khác nhau, nay được ghi rõ cả hai.

Qua pipeline của hệ thống: 17 kịch bản và 3 kịch bản hợp lệ mới, chạy trên phiên bản trước và sau thay đổi với cùng mô hình đã huấn
luyện và cùng bộ chạy kịch bản (đã sửa, mục 6). "Bước" là lần thử đầu tiên có cảnh báo, kèm hành động cao nhất:

| Kịch bản | Trước: cảnh báo | Trước: bước · hành động | Sau: cảnh báo | Sau: bước · hành động |
|---|---|---|---|---|
| Rải mật khẩu chậm | ml_anomaly ×17 | 1/18 · allow | hybrid_risk ×17 | 1/18 · alert |
| Botnet phân tán vào một tài khoản | hybrid_risk ×2; ml_anomaly ×8 | 1/8 · alert | hybrid_risk ×3 | 1/8 · alert |
| Proxy cùng quốc gia, khác nhà mạng | ml_anomaly ×1 | 1/1 · allow | hybrid_risk ×1 | 1/1 · alert |
| Xoay User-Agent | hybrid_risk ×1; ml_anomaly ×9 | 1/9 · alert | hybrid_risk ×2 | 1/9 · alert |
| Tài khoản ngủ đông đăng nhập lại | hybrid_risk ×1; ml_anomaly ×1 | 1/1 · alert | hybrid_risk ×1 | 1/1 · alert |
| Mô phỏng tinh vi (Targeted mimic) | hybrid_risk ×1; ml_anomaly ×1 | 1/1 · alert | hybrid_risk ×1 | 1/1 · alert |
| Dò danh sách tài khoản | - | - · allow | - | - · allow |
| Nhồi thông tin đăng nhập quy mô lớn | hybrid_risk ×6; ml_anomaly ×16 | 1/16 · alert | hybrid_risk ×13 | 1/16 · step_up |
| Di chuyển bất khả thi | hybrid_risk ×1; ml_anomaly ×1 | 2/2 · step_up | hybrid_risk ×1 | 2/2 · step_up |
| User-Agent là bot | - | - · allow | - | - · allow |
| Nhịp thử đều như máy | hybrid_risk ×1 | 5/10 · alert | hybrid_risk ×1 | 5/10 · alert |
| Tor exit node | - | - · allow | - | - · allow |
| IP datacenter | - | - · allow | - | - · allow |
| IP VPN thương mại | - | - · allow | - | - · allow |
| Cùng lúc nhiều quốc gia | hybrid_risk ×1; ml_anomaly ×1 | 2/2 · step_up | hybrid_risk ×1 | 2/2 · step_up |
| Thử từ nhiều quốc gia | - | - · allow | - | - · allow |
| E2E TC1: 5 lần sai + 1 lần đúng | hybrid_risk ×1 | 5/6 · step_up | hybrid_risk ×1 | 5/6 · step_up |
| Hợp lệ: tài khoản mới, 6 ngày | ml_anomaly ×1 | 1/6 · allow | - | - · allow |
| Hợp lệ: tài khoản cũ, theo thói quen, 5 ngày | hybrid_risk ×1 | 1/5 · alert | hybrid_risk ×1 | 1/5 · alert |
| Hợp lệ: tài khoản cũ, điện thoại mới ở thành phố khác | hybrid_risk ×1; ml_anomaly ×1 | 1/3 · alert | hybrid_risk ×1 | 1/3 · alert |

- Không kịch bản nào mất phát hiện hay bị phát hiện muộn hơn. Tổng số hàng cảnh báo giảm từ 74 xuống 44 (mỗi lần thử còn tối đa một
  cảnh báo, chống trùng lặp giờ áp dụng cả cho bằng chứng của tầng 3).
- Tài khoản mới hợp lệ không còn bị báo, đạt điều kiện hoàn thành của bước này.
- Hai kịch bản trước chỉ có `ml_anomaly` trong khi hybrid nói "cho qua" (rải mật khẩu chậm, proxy cùng quốc gia) nay có hành
  động `alert`, cùng loại mâu thuẫn đã gỡ cho tầng 1 ([`architecture-history.md#mot-bo-luat`](architecture-history.md#mot-bo-luat)). Nhồi thông tin lên `step_up` nhờ tầng 3 cộng với các luật.
- Đăng nhập theo thói quen: `ml_geo` chỉ 0,01-0,07 cả 5 ngày. Cảnh báo ở ngày đầu của kịch bản này là của `hybrid_cp2` (0,50),
  có từ trước, không do thay đổi này; việc hiệu chỉnh `hybrid_cp2` cho người dùng Việt Nam nằm ở [`calibration.md#do-lech-mien`](calibration.md#do-lech-mien).
- Rải mật khẩu chậm ra 17 cảnh báo vì 17 tài khoản khác nhau bị nhắm cách nhau 25 phút (ngoài cửa sổ gộp 15 phút); tương quan
  chiến dịch đã gom chúng; việc gộp theo sự cố được làm ở bước sau ([`architecture.md`](architecture.md) mục 2).

### 6. Lỗi tìm ra khi đo

- Bộ chạy kịch bản dựng lịch sử sai (`scripts/attack_scenario_runner.py::_insert_baseline`, dùng chung, và
  `measure_untested_behaviors.py`): lịch sử "quen thuộc" chèn thẳng vào `login_events`, nhưng mô hình địa lý-thời gian đọc
  thiết bị/vị trí quen từ bảng `known_devices`/`known_locations` và giờ quen từ `user_baseline`, ba bảng này chỉ
  được ghi khi một lần đăng nhập thành công đi qua pipeline. Hệ quả: với tầng 3, mọi tài khoản có lịch sử trong kịch bản đều
  là "thiết bị mới + vị trí mới". Ghi chú "`ml_anomaly` gần như luôn kêu, kể cả khi đăng nhập khớp hệt thói quen" một
  phần là do chính lỗi này. Đã sửa: mỗi dòng lịch sử thành công được ghi sổ y như pipeline làm. Bảng ở mục 5 chạy lại cả hai
  phía với bộ chạy đã sửa; số trong [`architecture-history.md#mot-bo-luat`](architecture-history.md#mot-bo-luat) đo bằng bộ chạy cũ, nhưng
  phần luật/bộ chấm điểm của bảng đó (số cảnh báo, bước, hành động) đo lại bằng bộ chạy mới vẫn giống hệt ở cả 17 kịch bản, chỉ số
  `ml_anomaly` là không đáng tin.
- Cùng lỗi trong test `test_pipeline_mr13.py` ("đăng nhập bình thường không tạo cảnh báo"): lịch sử chèn thẳng, dồn trong một
  ngày, 30 ngày trước. Trước đây test chỉ đếm `hybrid_risk` nên không thấy `ml_anomaly`; nay test dựng lịch sử như thật và đếm
  mọi loại cảnh báo.
- Khối khoá tự động so `expires_at` đọc từ SQLite (không múi giờ) với mốc có múi giờ → `TypeError`, cả khối hybrid
  bị bỏ. Chỉ lộ ra khi một kịch bản mô phỏng đi tới nhánh gia hạn khoá; đã sửa bằng `ensure_utc`.

### 7. Giới hạn

- Dữ liệu tự sinh. Độ dốc, bảng cold-start và mọi recall ở trên đo trên dữ liệu do nhóm sinh ra; ranh giới "bất thường" do
  chính bộ sinh định nghĩa. Mốc và trần là lựa chọn thiết kế có lý do (giữ điểm làm việc cũ; một mình chỉ cảnh báo), không
  phải xác suất đo trên tấn công thật.
- Mô hình học trên lần đăng nhập thành công; trên luồng thật nó chấm mọi lần thử của tài khoản đã qua cổng (kể cả lần sai)
  giống hệt phạm vi của `ml_anomaly` trước đây, chưa đo riêng độ chính xác trên lần thử sai.
- 9,2% ca bất thường của dữ liệu nằm trong vùng cold-start, tầng 3 không còn chấm (mục 2).
- Gộp max bỏ qua trường hợp hai mô hình thật sự độc lập cùng thấy bất thường (khi đó noisy-OR mới đúng), chọn phía an toàn vì
  hai mô hình dùng chung tín hiệu và nền của `hybrid_cp2` đang lệch.
- `rapid_fire` vẫn 0%: đặc trưng `logins_last_24h` không đủ; về sau được thay bằng luật `success_burst` ([`calibration.md#mo-rong-1`](calibration.md#mo-rong-1)).

### 8. Kiểm thử

- `test_pipeline_mr22.py` (qua pipeline thật, mô hình tầng 3 giả luôn gắn cờ, không phụ thuộc artifacts): 5 lần đầu của tài
  khoản mới không bị chấm (điểm tầng 3 vẫn được ghi); lần thứ 6 thành một cảnh báo có nguồn `ml_geo` kèm diễn giải,
  họ tấn công "địa lý-thời gian", không còn `ml_anomaly`; một mình chỉ `alert` dù biên độ cực lớn; mô hình train trước đây
  (không có độ dốc) bị bỏ qua; lần không bị gắn cờ chỉ góp bằng chứng yếu.
- `test_hybrid_calibration.py` (mốc, đơn điệu, trần, công thức trần, trần không dưới ngưỡng alert), `test_hybrid_combine.py`
  (max giữa hai mô hình, noisy-OR với luật, nhãn), `test_hybrid_runtime.py` (neo theo ngưỡng nhóm), `test_alert_intelligence.py`
  (họ tấn công khi `ml_geo` dẫn đầu), `test_ml_model.py` (`margin`, độ dốc, cổng), `test_ml_geo_mr22.py` (độ dốc, bảng cold-start,
  "qua cổng thì quyết định trùng ngưỡng mô hình", seed của bộ sinh dữ liệu).
