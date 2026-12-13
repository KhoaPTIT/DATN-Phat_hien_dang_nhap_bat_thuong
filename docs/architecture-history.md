# Quá trình hoàn thiện kiến trúc

> Báo cáo thực nghiệm theo giai đoạn: thiết kế và số đo được ghi tại thời điểm thực hiện, hệ thống đã thay đổi sau đó. Mô tả hệ thống
> hiện hành: [`architecture.md`](architecture.md).

Tài liệu ghi lại hai bước thay đổi kiến trúc lớn: tích hợp rule engine và mô hình vào luồng đăng nhập, sau đó hợp nhất các cơ chế chồng nhau thành một bộ luật duy nhất. Kiến trúc hiện hành: [`architecture.md`](architecture.md).

Các phần:

1. [Tích hợp rule engine và mô hình vào luồng đăng nhập](#tich-hop)
2. [Một bộ luật duy nhất](#mot-bo-luat)

<a id="tich-hop"></a>

## Phần 1. Tích hợp rule engine và mô hình vào luồng đăng nhập
Bước này nối rule engine v2 và bộ chấm điểm kết hợp (hybrid risk engine) vào luồng `/login`, thay vì chỉ chạy ngoại tuyến trên RBA.
Migration: [`db-schema.md`](db-schema.md). Khác các báo cáo sinh tự động bằng script, tài liệu này được viết tay vì không có một lượt chạy
ngoại tuyến duy nhất để đo; mỗi số liệu đều ghi nguồn để kiểm lại được.

### 1. Kiến trúc

`app/detection/pipeline.py` (chạy nền sau khi `/login` đã trả response) có thêm một khối mới, chạy song song với tầng 1 (luật cũ),
tầng 2 (điểm rủi ro) và tầng 3 (mô hình địa lý-thời gian) chứ chưa thay thế chúng:

1. Phân tích User-Agent và tra ASN (`app/utils/device.parse_user_agent`, `app/detection/geoip.lookup_asn`), ghi vào cột mới
   của `login_events` (`asn`, `os_name`, `browser_name`, `device_type`).
2. Rule engine v2 (`app/detection/rule_engine_runtime.build_rule_engine`): dựng một `RuleEngine` cho mỗi lần
   chấm; trạng thái cửa sổ thời gian (đếm lần sai, IP/UA khác nhau...) nằm trong Redis (`RedisStore`, dùng
   chung kết nối với `rate_counter.py`, khoá tiền tố `rule:` không đụng nhau, bền qua restart); lịch sử tài khoản
   và thống kê ASN toàn cục dựng lại từ DB cho mỗi lần chấm thay vì giữ trong bộ nhớ tiến trình, luôn đúng dù chạy
   nhiều worker hay vừa restart. Blocklist (bảng `blocklist` mới) nạp lại thành `Blocklist` trong bộ nhớ, cache 15 giây.
3. Đặc trưng RBA (`app/detection/rba_live_features.py`): dựng `HistorySummary` (kiểu đã có sẵn,
   `ml/rba/features.py`) bằng truy vấn nhắm chỉ mục, không phải một bản sao công thức riêng, cùng hàm
   `features_from_summary` dùng để train `hybrid_cp2` trên RBA. Đếm toàn cục (độ hiếm/LLR) cache TTL 30 giây (không
   nhắm được một chỉ mục hẹp).

> Về sau, bước 2 và 3 đọc chung một ngữ cảnh đăng nhập ([`login_context.py`](../backend/app/detection/login_context.py)):
> lịch sử tài khoản ở dạng tổng hợp do DB tự đếm (trước đó cả rule engine lẫn đặc trưng đều nạp toàn bộ lịch sử tài
> khoản vào Python), và một bộ đếm toàn cục có khoá thay cho hai bộ riêng (`DbGlobalStats` của rule engine trước đó
> quét toàn bảng ở mọi lần đăng nhập có ASN). Đặc trưng không đổi, kiểm bằng `tests/test_login_context.py`; số đo ở
> [`performance.md`](performance.md).
4. Bộ chấm điểm kết hợp (`app/detection/hybrid_runtime.py`): nạp mô hình theo `model_registry` (mục 3), chấm bằng
   `combine_risk` với đầu vào là kết quả bước 2 (`evaluation.hits`) và bước 3 (xác suất ML) → điểm 0-100 +
   hành động, ghi vào `login_events.hybrid_risk_score`/`hybrid_action`.
5. Hành động khác `allow` → tạo `Alert` (`alert_type="hybrid_risk"`, `rule_id`, `explanation` JSON là danh sách đóng
   góp); hành động `step_up`/`lock` → thêm một hàng `response_actions` (ở bước này status luôn là `"recommended"`, chưa thực thi,
   xem mục 5) và một hàng `audit_log`.

Toàn bộ khối này nằm trong một `try/except` riêng: lỗi ở bất kỳ bước nào (đặc trưng, rule engine, mô hình) được ghi
log và bỏ qua, không được làm mất alert của tầng 1-2-3 hay làm sập luồng đăng nhập, kiểm bằng test (mục 6).

### 2. Nạp model theo phiên bản, fallback an toàn

`model_registry` (bảng mới) lưu phiên bản mô hình `hybrid_cp2` đang active (artifact `.joblib`, hồ sơ hiệu chỉnh,
`feature_signature` lúc train). Tự đăng ký lúc ứng dụng khởi động nếu artifact có sẵn trên đĩa và chưa có hàng nào.
`app/detection/hybrid_runtime.HybridEngine.load()` nạp phiên bản active; bất kỳ bước nào lỗi (thiếu hàng active, thiếu
file, `feature_signature` lệch với mã hiện tại) đều bị nuốt và ghi log, khi đó dùng hồ sơ dự phòng cố định (chỉ
luật + danh tiếng, không có ML, bands rộng rãi `alert_at=40/step_up_at=65/lock_at=85`), không bao giờ tắt hẳn việc
phát hiện chỉ vì mô hình lỗi. Kiểm bằng test: thiếu hàng active, file `.joblib` hỏng/thiếu, `feature_signature` lệch,
hàng active không có `profile_path` (`tests/test_hybrid_runtime.py`).

### 3. Kết quả đo độ trễ và tải

#### 3.1 Độ trễ pipeline nền (trong tiến trình, `app/detection/perf.py`)

Đo trực tiếp bằng `perf.timer(...)` quanh từng bước, cùng tiến trình Python (không qua HTTP), phản ánh đúng chi phí
tính toán, không lẫn overhead mạng/bcrypt của endpoint. Trên DB Postgres thật (dev), 21 lần chấm liên tiếp cho một tài
khoản đã có lịch sử:

| Giai đoạn | mean | p50 | p95 | p99 | max |
|---|---|---|---|---|---|
| `rule_engine` | 6,7 ms | 8,8 ms | 10,6 ms | 10,7 ms | 10,7 ms |
| `rba_features` | 5,3 ms | 2,9 ms | 3,2 ms | 54,2 ms | 54,2 ms |
| `hybrid` (gồm cả hai trên) | 12,1 ms | 11,8 ms | 13,3 ms | 59,1 ms | 59,1 ms |
| `pipeline` (toàn bộ, gồm GeoIP/tầng 1-2-3/commit) | 28,1 ms | 26,6 ms | 28,6 ms | 134,2 ms | 134,2 ms |

`rba_features` có đúng một lần tính chậm (~54 ms, lần đầu, cache đếm toàn cục còn trống, phải quét); các lần sau
trong TTL (30 giây) chỉ ~3 ms. Kết luận: bản thân pipeline nền, tính trong tiến trình, nhanh và không phải chỗ
nghẽn khi tải cao (mục 3.2).

#### 3.2 Độ trễ và tải qua HTTP thật (`scripts/benchmark_login.py`, server thật ở `localhost:8000`, Postgres+Redis Docker)

| Kịch bản | min | median | p95 | p99 | max |
|---|---|---|---|---|---|
| 50 request tuần tự | 267 ms | 280 ms | 346 ms | 2.300 ms | 2.300 ms |
| 100 request, 10 đồng thời | 1.006 ms | 2.035 ms | 2.703 ms | 3.090 ms | 3.090 ms |
| 200 request, 20 đồng thời | 1.448 ms | 3.612 ms | 4.991 ms | 6.046 ms | 6.111 ms |

So với con số cũ (khoảng 250-260 ms, chủ yếu bcrypt khoảng 227 ms), đo tuần tự vẫn tương đương (khoảng 280 ms trung vị), đúng như kỳ
vọng vì pipeline chạy nền nên không cộng vào thời gian phản hồi. p99 tuần tự thỉnh thoảng nhảy lên
~2,3 giây (một vài lần trong 50, nghi cache đếm toàn cục hết hạn đúng lúc, hoặc GC/độ trễ hệ điều hành, chưa cô lập
được nguyên nhân chính xác).

> Về sau đã xác định được: khoảng 2,3 giây là chi phí của máy đo, không phải server: script gọi `localhost`, trên Windows
> "localhost" thử IPv6 trước trong khi uvicorn chỉ nghe IPv4, mỗi kết nối mới mất thêm ~2 giây (đo: 2.073 ms so với 30 ms
> qua `127.0.0.1`). Còn độ trễ tăng mạnh khi đồng thời chủ yếu do bcrypt chạy thẳng trong hàm `async` `/login`, chặn vòng
> lặp sự kiện: đã chuyển sang threadpool. Số đo mới: [`performance.md`](performance.md) mục 3.

Phát hiện quan trọng, đã sửa ngay ở bước này: `run_detection_pipeline` vốn khai báo `async def` nhưng bên trong
gọi toàn bộ I/O đồng bộ (SQLAlchemy driver `psycopg2`, redis-py đồng bộ), nghĩa là chạy trực tiếp trên vòng lặp sự
kiện dùng chung cho mọi kết nối, chặn cả việc nhận request mới trong lúc một pipeline nền đang chạy. Đo tải (20 request
đồng thời) trước khi sửa cho ra `httpx.ReadTimeout` (client bỏ cuộc sau 10 giây) chứ không phải chỉ chậm. Đã sửa bằng
cách tách hàm thành một lõi đồng bộ (`_run_detection_pipeline_sync`, giữ nguyên toàn bộ logic) chạy trong
`asyncio.to_thread`, còn `run_detection_pipeline` (`async def`) chỉ còn việc gọi nó rồi broadcast WebSocket (thao tác
`await` duy nhất thật sự cần vòng lặp sự kiện). Cũng tăng `pool_size`/`max_overflow` của SQLAlchemy (mặc định 5+10,
không đủ khi nhiều pipeline nền cần vài kết nối ngắn cùng lúc) lên 20+20 (`app/database.py`). Sau hai thay đổi này, tải
20 đồng thời không còn timeout (bảng trên), nhưng độ trễ vẫn tăng mạnh so với tuần tự.

Vấn đề còn lại sau khi sửa (để lại cho bước tối ưu sau, [`performance.md`](performance.md) mục 3): độ trễ dưới tải vẫn cao (median
khoảng 3,6 giây ở 20 đồng thời). Có hai nguyên nhân nghi ngờ, chưa tách được phần đóng góp: (1) bcrypt (khoảng 227 ms, thuần CPU) giữ GIL của Python khi băm mật khẩu, nên nhiều request đồng thời không thật sự chạy song song trên
CPU dù có nhiều luồng; (2) mỗi lần chấm cần khoảng 5-10 lượt round-trip DB (lịch sử tài khoản, đặc trưng RBA, ghi
alert/response_action/audit_log): dưới tải, các lượt này có thể xếp hàng chờ dù đã tăng pool. Từng thử nới thêm
executor mặc định của `asyncio.to_thread` (64 luồng) nhưng đo lại không thấy cải thiện rõ (có lần còn chậm hơn) nên
đã bỏ thay đổi đó: giữ đúng những gì đo được là có lợi thật (tách thread + tăng pool DB), không giữ lại thay đổi
chưa chứng minh được ích lợi.

### 4. Trôi đặc trưng (PSI), `ml/rba/drift.py`

`python -m ml.rba.drift`: PSI của 50 đặc trưng RBA, so tham chiếu (phân vùng `train` của RBA, 1.139.727 dòng, đúng
phân phối `hybrid_cp2` được huấn luyện) với hiện tại (đặc trưng tính lại từ chính pipeline realtime,
`compute_rba_features`, trên toàn bộ `login_events` thật `is_synthetic=False`, 1.576 dòng tại thời điểm đo,
gồm cả dữ liệu demo có sẵn và các lần đăng nhập thử/đo tải trong đợt này).

Kết quả: phần lớn đặc trưng "trôi đáng kể" (PSI > 1, có đặc trưng > 8), bảng đầy đủ ở
`backend/ml/artifacts/drift/report.txt` (không commit, sinh lại bằng `python -m ml.rba.drift > ml/artifacts/drift/report.txt`).
Không bất ngờ và không phải lỗi: web app mẫu có quy mô hoàn toàn khác RBA (66 user demo so với hàng triệu, số ASN/quốc
gia khác nhau xuất hiện đếm được trên đầu ngón tay so với hàng chục nghìn), các đặc trưng "độ hiếm" (`rare_*`, `llr_*`,
dựa trên `-log(xác suất)` ước lượng từ tần suất toàn cục) luôn trôi mạnh khi quy mô dân số khác nhau hàng nghìn lần,
bất kể mô hình có "đúng" hay không. Ngược lại, các cờ nhị phân (`new_*`) hoàn toàn ổn định (PSI = 0,000) vì ý nghĩa
của chúng (mới/không mới) không phụ thuộc quy mô dân số.

Kết luận cho việc dùng `hybrid_cp2` trên dữ liệu thật: điểm ML tính từ `login_events` hiện tại không được xem là
đã hiệu chỉnh đúng cho quy mô dân số nhỏ này: đây là lý do chính hồ sơ hiệu chỉnh ([`hybrid-risk-engine.md`](hybrid-risk-engine.md)) ghi
"chưa chuyển miền sang live". Việc khắc phục nằm ngoài phạm vi bước này và được làm về sau bằng độ lệch miền
([`calibration.md#do-lech-mien`](calibration.md#do-lech-mien)); công cụ (`ml.rba.drift`) đã sẵn sàng để
theo dõi định kỳ khi dữ liệu thật tăng lên.

### 5. Giới hạn đã biết

- `response_actions`/`blocklist_hit` ở bước này chỉ là đề xuất: chưa có gì thực sự khoá tài khoản hay từ chối đăng nhập
  (`status='recommended'`, web app mẫu chưa có bước xác thực thêm). Việc thực thi được làm ở bước sau
  ([`automated-response.md`](automated-response.md)).
- Lịch sử tài khoản và thống kê ASN được dựng lại từ cơ sở dữ liệu mỗi lần (không giữ trạng thái tiến trình), đúng dù restart/nhiều
  worker, nhưng có 2 cache TTL ngắn (đếm toàn cục RBA 30 giây, blocklist 15 giây) nên có độ trễ nhỏ giữa lúc dữ liệu
  đổi và lúc pipeline thấy: chấp nhận được cho quy mô hiện tại, ghi rõ trong docstring từng module.
  Một số truy vấn (đếm toàn cục) quét toàn bảng `login_events`, không nhắm chỉ mục, với
  bảng lớn hơn nhiều cần thay bằng bộ đếm tăng dần lưu riêng, ngoài phạm vi (demo hiện có vài nghìn dòng, đủ
  nhanh: xem mục 3.1).
- PSI cho thấy độ trôi lớn (mục 4): điểm học máy trên dữ liệu thật chưa được hiệu chỉnh đúng quy mô, ở bước này chỉ nên đọc
  điểm kết hợp như một tín hiệu tham khảo thêm (cùng vai trò với `ml_anomaly_score` của tầng 3 cũ), không phải
  con số đã kiểm định trên chính dữ liệu thật.
- Độ trễ dưới tải đồng thời cao vẫn còn sau khi sửa lỗi chặn vòng lặp sự kiện (mục 3.2), nghi bcrypt (GIL) và số
  lượt round-trip DB mỗi lần chấm; chưa cô lập rạch ròi, để lại cho việc tối ưu sau nếu cần mở rộng tải thật.
- Migration đã được chạy lên PostgreSQL của môi trường phát triển (`alembic upgrade head`, revision `e1318f3ac8e5`), xác nhận bằng truy
  vấn `information_schema` trực tiếp, không chỉ đọc file migration.

<a id="mot-bo-luat"></a>

## Phần 2. Một bộ luật duy nhất
Trước khi hợp nhất, một lần đăng nhập đi qua năm cơ chế chồng nhau: tầng 1 (ba luật đếm Redis riêng, mỗi lần khớp
tạo một alert riêng), tầng 2 (bảng cộng điểm tay, alert `high_risk_score`), tầng 3 (ML địa lý-thời gian,
alert `ml_anomaly`), rule engine v2 (19 luật) và hybrid risk engine (alert `hybrid_risk`). Hai trong số đó,
tầng 1 và rule engine v2, chấm cùng dấu hiệu dò mật khẩu, nhồi thông tin, di chuyển bất khả thi bằng hai bộ đếm
khác nhau; một cuộc tấn công ra nhiều cảnh báo cho cùng một sự việc.

Thay đổi: xoá tầng 1 và tầng 2. Mọi dấu hiệu đó chỉ còn là luật của rule engine v2, và luật xác định mang hành động tối thiểu để vẫn
tự cảnh báo được. Mã: [`app/detection/engine/`](../backend/app/detection/engine/),
[`app/detection/hybrid/combine.py`](../backend/app/detection/hybrid/combine.py),
[`app/detection/pipeline.py`](../backend/app/detection/pipeline.py). Danh mục luật (tự sinh): [`rule-catalog.md`](rule-catalog.md).

### 1. Ánh xạ thành phần cũ → mới

| Thành phần cũ | Điều kiện | Sau khi hợp nhất |
|---|---|---|
| Tầng 1 `brute_force` | ≥ 5 lần sai vào một tên đăng nhập / 5 phút | luật v2 `brute_force` (cùng ngưỡng), hành động tối thiểu `alert` |
| Tầng 1 `credential_stuffing` | ≥ 10 lần sai và ≥ 5 tên khác nhau từ một IP / 5 phút | luật v2 `credential_stuffing` (cùng ngưỡng, thêm phạm vi ASN), tối thiểu `alert` |
| Tầng 1 `impossible_travel` | > 900 km/h giữa hai lần thử liên tiếp | luật v2 `impossible_travel` (cùng ngưỡng), tối thiểu `alert`; toạ độ điểm trước đi theo cảnh báo hybrid để bản đồ vẫn vẽ đường nối |
| Tầng 2 "chuỗi sai +40" | đang bị dò mật khẩu (= điều kiện tầng 1 `brute_force`) | luật v2 `brute_force` (như trên) |
| Tầng 2 "thành công sau chuỗi sai +50" | thành công sau ≥ 3 lần sai / 5 phút | luật v2 `success_after_failures` (≥ 5 lần / 10 phút, ngưỡng có sẵn, chặt hơn để giảm báo nhầm), tối thiểu `step_up` |
| Tầng 2 "lệch giờ +20" | giờ đăng nhập lệch > 2,5 độ lệch chuẩn so với thói quen | đặc trưng ML `hour_deviation_from_avg` (tầng 3, thành nguồn bằng chứng của hybrid) |
| Tầng 2 "vị trí lạ +30" | (quốc gia, thành phố) chưa từng thành công | đặc trưng ML `is_new_location` (tầng 3) và `new_country`/`llr_country` (mô hình `hybrid_cp2`) |
| Ghi đè `blocklist_hit` của hybrid | nguồn trong blocklist | luật `blocklist_hit` với hành động tối thiểu `lock` |

Công thức tầng 2 vẫn còn, nhưng chỉ là phương pháp đối chứng trong phép so sánh tầng 2 với ML
([`ml/tier2_baseline.py`](../backend/ml/tier2_baseline.py), dùng bởi `ml/evaluate.py`), để con số đã đưa vào
[`ml-geo-model.md#danh-gia`](ml-geo-model.md#danh-gia) vẫn chạy lại được. Luồng đăng nhập không còn dùng nó.

### 2. Hành động tối thiểu

Vấn đề: trọng số của luật trong hybrid là độ chính xác đo trên RBA. RBA không có toạ độ, IP là giả, gần như không có
bot, nên nhiều luật xác định không đo được hoặc chỉ đo trên mẫu rất nhỏ: `impossible_travel` 5% (mặc định), `brute_force`
10,1%, `success_after_failures` 0,0% (mẫu 40 dòng). Chỉ 1/19 luật (`credential_stuffing`, 34,6%) đủ một mình vượt
ngưỡng cảnh báo; trước khi hợp nhất, dò mật khẩu và di chuyển bất khả thi chỉ được cảnh báo nhờ tầng 1 đứng riêng.

Cách giải quyết không phải là nâng trọng số bằng tay: trọng số là xác suất đo được, nâng tay làm sai ý nghĩa của nó. Thay vào đó
mỗi luật xác định khai báo `min_action` (`RuleSpec`, [`registry.py`](../backend/app/detection/engine/registry.py)):

- khớp ở chế độ `enforce` → hành động ít nhất là mức đó (`alert` < `step_up` < `lock`), bất kể điểm;
- xác suất của bằng chứng (`RiskResult.probability`) không đổi; chỉ điểm hiển thị được nâng lên ngưỡng thấp nhất của
  hành động đó (ví dụ brute force: bằng chứng 10% → điểm hiển thị = `alert_at`), để không có cảnh báo kiểu "điểm 10 nhưng bị khoá";
- nhiều luật cùng ép thì lấy mức nặng nhất; điểm đã tự đạt mức cao hơn thì luật không đổi gì (`overridden_by = None`);
- cảnh báo ghi rõ luật nào đã ép (`explanation.forced_by`, câu "Mức '…' là hành động tối thiểu của luật …").

| Luật | Hành động tối thiểu (tạm thời) |
|---|---|
| `brute_force`, `credential_stuffing`, `impossible_travel` | `alert` |
| `success_after_failures` | `step_up` (người dùng thật gõ sai nhiều lần chỉ phải xác thực thêm; kẻ đã đoán trúng mật khẩu bị chặn ở bước đó) |
| `blocklist_hit` | `lock` |

Các mức này là tạm thời theo kế hoạch, được chốt lại bằng số đo báo nhầm trên lưu lượng hợp lệ khó ([`calibration.md#trong-so-luat`](calibration.md#trong-so-luat)).

Chế độ của luật được định nghĩa lại (trước đây tài liệu ghi "shadow không tạo cảnh báo", đúng với rule engine chạy riêng
lúc replay, nhưng sai trên luồng thật, nơi chỉ hybrid tạo cảnh báo; đã đo ở
[`untested-behaviors-measured.md`](untested-behaviors-measured.md)):

- `enforce`: bằng chứng có trọng số + được ép hành động tối thiểu;
- `shadow`: vẫn là bằng chứng có trọng số (theo độ chính xác đã hiệu chỉnh), nhưng không bao giờ tự ép hành động;
- `off`: không chạy.

Quản trị viên đổi chế độ ở trang "Cấu hình luật"; trang này giờ hiện cả hành động tối thiểu của từng luật.

### 3. Đo trước/sau trên cùng kịch bản

Chạy lại 9 kịch bản trước ([`attack-scenarios-v2.md`](attack-scenarios-v2.md)), 7 kịch bản bổ sung
([`untested-behaviors-measured.md`](untested-behaviors-measured.md)) và một kịch bản tái hiện E2E TC1 qua pipeline của hệ thống
(cơ sở dữ liệu cô lập, mô hình `hybrid_cp2`), trước và sau khi hợp nhất. "Bước" là lần thử đầu tiên có cảnh báo không tính
`ml_anomaly` (tầng 3 gần như luôn kêu với tài khoản mới: xem caveat ở attack-scenarios-v2.md), kèm hành động hybrid cao nhất.

> Ở bước sau, bộ chạy kịch bản được phát hiện là dựng lịch sử nền thiếu bảng thiết bị/vị trí quen, nên số `ml_anomaly` của bảng này
> không đáng tin. Phần không tính `ml_anomaly` (luật và bộ chấm điểm: số cảnh báo, bước, hành động) đo lại bằng bộ chạy đã sửa thì giống
> hệt ở cả 17 kịch bản. Bảng đo lại với bộ chạy đã sửa: [`ml-geo-model.md#nguon-ml-geo`](ml-geo-model.md#nguon-ml-geo) mục 5.

| Kịch bản | Trước: cảnh báo | Trước: bước · hành động | Sau: cảnh báo | Sau: bước · hành động |
|---|---|---|---|---|
| Rải mật khẩu chậm | ml_anomaly ×18 | chỉ `ml_anomaly` · allow | ml_anomaly ×18 | chỉ `ml_anomaly` · allow |
| Botnet phân tán vào một tài khoản | impossible_travel ×5; ml_anomaly ×6 | 1/8 · allow | hybrid_risk ×2 (impossible_travel); ml_anomaly ×6 | 1/8 · alert |
| Proxy cùng quốc gia, khác nhà mạng | ml_anomaly ×1 | chỉ `ml_anomaly` · allow | ml_anomaly ×1 | chỉ `ml_anomaly` · allow |
| Xoay User-Agent | brute_force ×5; high_risk_score ×5; ml_anomaly ×9 | 5/9 · allow | hybrid_risk ×1 (brute_force); ml_anomaly ×9 | 5/9 · alert |
| Tài khoản ngủ đông đăng nhập lại | hybrid_risk ×1 (datacenter_ip); ml_anomaly ×1 | 1/1 · alert | hybrid_risk ×1 (datacenter_ip); ml_anomaly ×1 | 1/1 · alert |
| Mô phỏng tinh vi (Targeted mimic) | hybrid_risk ×1 (chỉ ML); ml_anomaly ×1 | 1/1 · alert | hybrid_risk ×1 (chỉ ML); ml_anomaly ×1 | 1/1 · alert |
| Dò danh sách tài khoản | - | - · allow | - | - · allow |
| Nhồi thông tin đăng nhập quy mô lớn | credential_stuffing ×7; hybrid_risk ×6 (credential_stuffing) | 10/16 · alert | hybrid_risk ×6 (credential_stuffing) | 10/16 · alert |
| Di chuyển bất khả thi | hybrid_risk ×1 (impossible_travel); impossible_travel ×1; ml_anomaly ×2 | 2/2 · step_up | hybrid_risk ×1 (impossible_travel); ml_anomaly ×2 | 2/2 · step_up |
| User-Agent là bot | - | - · allow | - | - · allow |
| Nhịp thử đều như máy | brute_force ×6 | 5/10 · allow | hybrid_risk ×1 (brute_force) | 5/10 · alert |
| Tor exit node | - | - · allow | - | - · allow |
| IP datacenter | - | - · allow | - | - · allow |
| IP VPN thương mại | - | - · allow | - | - · allow |
| Cùng lúc nhiều quốc gia | hybrid_risk ×1 (impossible_travel); impossible_travel ×1; ml_anomaly ×2 | 2/2 · step_up | hybrid_risk ×1 (impossible_travel); ml_anomaly ×2 | 2/2 · step_up |
| Thử từ nhiều quốc gia | - | - · allow | - | - · allow |
| E2E TC1: 5 lần sai + 1 lần đúng | brute_force ×1; high_risk_score ×2; hybrid_risk ×1 (success_after_failures); ml_anomaly ×6 | 5/6 · step_up | hybrid_risk ×1 (success_after_failures); ml_anomaly ×6 | 5/6 · step_up |

Kết luận:

- Không kịch bản nào mất phát hiện, không kịch bản nào bị phát hiện muộn hơn (bước đầu tiên giữ nguyên ở cả 17). Không mất hành vi vững
  nào so với bảng 10/25 ([`behavior-coverage-matrix.md`](behavior-coverage-matrix.md) mục 4).
- Ba kịch bản trước đây chỉ có cảnh báo tầng 1 trong khi hybrid nói "cho qua" (`allow`), botnet phân tán, xoay User-Agent,
  nhịp đều như máy: nay có hành động `alert`; trước đó hai cơ chế đưa ra hai kết luận trái nhau cho cùng một lần thử.
- Số cảnh báo không tính `ml_anomaly` trên 17 kịch bản giảm từ 44 xuống 15 (dò mật khẩu 5 lần sai trước đây ra 5 cảnh báo tầng 1 và 5
  cảnh báo tầng 2, nay ra 1 cảnh báo nhờ chống trùng lặp). Mục tiêu "một sự cố = một cảnh báo" được hoàn tất ở bước sau
  ([`architecture.md`](architecture.md) mục 2, [`testing.md`](testing.md) mục 4).
- Các khoảng trống đã biết vẫn còn: dò danh sách tài khoản, bot UA, Tor/datacenter/VPN, thử từ nhiều quốc gia không có cảnh báo
  (trọng số 0-5%, không có hành động tối thiểu). Các khoảng trống này được xử lý ở các bước sau ([`calibration.md#trong-so-luat`](calibration.md#trong-so-luat),
  [`calibration.md#mo-rong-1`](calibration.md#mo-rong-1), [`calibration.md#mo-rong-2`](calibration.md#mo-rong-2)).

### 4. Đánh đổi và giới hạn

- Chỉ còn một đường xử lý. Trước đây khối hybrid hỏng thì alert tầng 1 vẫn còn làm dự phòng; giờ không còn. Các thành phần
  của khối (ngữ cảnh đăng nhập, rule engine, mô hình) đều không raise với lỗi thường gặp, khối vẫn được bọc riêng để lỗi không
  làm mất lần đăng nhập đã ghi (`tests/test_pipeline_mr12.py`).
- Tổ hợp "lệch giờ + vị trí lạ" (20 + 30 = 50, cảnh báo của tầng 2) không còn cảnh báo riêng. Hai dấu hiệu này vẫn được
  tầng 3 (ML) chấm và cảnh báo `ml_anomaly` như trước; ở bước sau tầng 3 được đưa vào bộ chấm điểm làm nguồn
  bằng chứng `ml_geo` ([`ml-geo-model.md#nguon-ml-geo`](ml-geo-model.md#nguon-ml-geo)).
- Điểm hiển thị của `blocklist_hit` đổi từ 100 (ghi đè cũ) thành ngưỡng `lock_at` của hồ sơ đang dùng; hành động vẫn là `lock`.
- Một điểm rủi ro cho mỗi lần đăng nhập: ở bước này cột `login_events.risk_score` (trước là điểm cộng tay của tầng 2) chứa đúng điểm
  của bộ chấm điểm kết hợp, cảnh báo `ml_anomaly` cũng mang điểm đó, bảng log và biểu đồ tiếp tục hoạt động; mức low/medium/high của bộ
  lọc nhật ký vẫn là 40/70. Ở bước sau, cột điểm cũ bị xoá và bộ lọc chuyển sang theo hành động (allow/alert/step_up/lock)
  ([`db-schema.md`](db-schema.md), [`api-contract.md`](api-contract.md)).
- Mức hành động tối thiểu là tạm thời, chưa có số đo báo nhầm.

### 5. Kiểm thử

- Xoá `test_rules.py`, `test_scoring.py`, `test_rate_counter.py` (mã tầng 1-2 đã xoá). Logic của các luật v2 thay thế đã có
  test riêng (`test_rule_engine_rules.py`). Thêm `test_pipeline_mr21.py` kiểm tra qua pipeline, với hồ sơ không có
  mô hình ML để hành động chỉ có thể đến từ luật: 5 lần sai/5 phút → `alert`; cùng 5 lần sai rải 30 phút (thời gian sự kiện) →
  không; `brute_force` chuyển sang shadow → vẫn góp điểm nhưng không ép; nhồi thông tin → `alert`; thành công sau 5 lần sai →
  `step_up`; Hà Nội rồi Mỹ sau 5 phút → cảnh báo kèm toạ độ hai điểm; mọi lần đăng nhập có đúng một điểm.
- `test_hybrid_combine.py`: cơ chế hành động tối thiểu trên sổ luật giả (không phụ thuộc mức đang đặt), cộng một test khoá
  đúng các mức tạm thời của kế hoạch. `test_geo.py`, `test_tier2_baseline.py`: phần còn dùng của mã cũ.
