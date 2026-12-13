# Đo và tối ưu tốc độ POST /login

> Báo cáo thực nghiệm theo giai đoạn: thiết kế và số đo được ghi tại thời điểm thực hiện, hệ thống đã thay đổi sau đó. Mô tả hệ thống
> hiện hành: [`architecture.md`](architecture.md). Số đo của đợt nghiệm thu: [`testing.md`](testing.md) mục 5.

Tài liệu ghi lại bốn đợt đo theo thứ tự thời gian. Đợt 1 đo phiên bản đầu (chỉ có tầng 1 và tầng 2). Đợt 2 (28/09/2026) đo lại sau khi
bổ sung rule engine v2, mô hình học máy và phản ứng tự động, khi đó hệ thống chậm đi rõ rệt. Đợt 3 (01/10/2026) profiling, sửa và đo lại;
chẩn đoán của đợt 2 (đọc mã nguồn, chưa profiling) đúng nhưng không chỉ ra nguyên nhân lớn nhất. Đợt 4 (03/10/2026) đo lại sau khi viết
lại pipeline.

## 1. Đợt 1: chạy phát hiện ở nền

### Phương pháp

`backend/scripts/benchmark_login.py`, 50 request tuần tự tới `POST /login` trên cùng máy (`localhost`), dùng tài khoản `alice`. Đo trước
khi tối ưu bằng cách tạm quay lại mã có detection engine chạy đồng bộ, chặn response (`git stash`), rồi đo sau khi tối ưu (detection
engine chạy nền qua `BackgroundTasks`).

### Kết quả

| Phiên bản | min | avg | median | p95 | max |
|---|---|---|---|---|---|
| Trước (đồng bộ) | 242.2 ms | 289.8 ms | 247.6 ms | 258.8 ms | 2328.5 ms |
| Sau (`BackgroundTasks`) | 248.9 ms | 303.4 ms | 260.3 ms | 282.6 ms | 2337.6 ms |

Thời gian phản hồi không cải thiện đáng kể, vì hai lý do:

1. bcrypt chiếm gần hết thời gian phản hồi. Đo riêng `verify_password()`:

   ```
   bcrypt.checkpw đơn lẻ: min=221.5ms avg=226.8ms max=237.1ms
   ```

   Với cost factor mặc định (12 rounds, cố ý chậm để chống brute force), một lần `bcrypt.checkpw()` đã chiếm khoảng 227 ms trong tổng
   khoảng 250-260 ms trung vị của cả request. Phần detection engine (GeoIP, Redis, vài truy vấn cơ sở dữ liệu) chỉ chiếm phần chênh lệch
   còn lại (khoảng 20-60 ms), nên dời nó ra nền không thể cải thiện quá phần đó.
2. Benchmark tuần tự trên một kết nối HTTP keep-alive không đo được lợi ích của `BackgroundTasks`. Lợi ích chính của việc tách detection
   ra nền là throughput khi có nhiều request đồng thời (máy chủ xử lý request tiếp theo trong lúc detection của request trước chạy nền),
   không phải độ trễ của từng request đơn lẻ.

### Nhận xét

- Dời detection engine ra `BackgroundTasks` ([`backend/app/detection/pipeline.py`](../backend/app/detection/pipeline.py)) vẫn đúng về
  kiến trúc: response không còn phụ thuộc số bước cơ sở dữ liệu/Redis mà detection engine cần, điều quan trọng khi detection nặng hơn (ví
  dụ thêm mô hình học máy).
- Mục tiêu độ trễ dưới 300 ms khó đạt với bcrypt cost factor mặc định. Đây là đánh đổi có chủ ý giữa bảo mật (chống brute force ngoại
  tuyến nếu cơ sở dữ liệu bị lộ) và độ trễ; hạ cost factor sẽ làm yếu chính hash, nên khoảng 250-300 ms được chấp nhận là chi phí bảo mật
  của bcrypt.
- Bộ nhớ đệm GeoIP (`app/detection/geoip.py`) vẫn được giữ vì có giá trị nếu chuyển sang dịch vụ GeoIP qua mạng; hiện `geoip2.Reader`
  đọc tệp cục bộ đã rất nhanh nên không đo được khác biệt.
- Kiểm tra hồi quy: toàn bộ 44 unit test lúc đó (gồm luật tầng 1 và chấm điểm tầng 2) vẫn qua sau khi chuyển sang `BackgroundTasks`.

## 2. Đợt 2: đo lại sau khi bổ sung rule engine v2 và mô hình học máy (28/09/2026)

Đo bằng `scripts/benchmark_login.py` với cùng tham số (vẫn tài khoản `alice`), backend, PostgreSQL và Redis của môi trường phát triển
đang chạy, không có tải nào khác ngoài chính benchmark:

| Kịch bản | min | avg | median | p95 | p99 / max |
|---|---|---|---|---|---|
| Đợt 1 (chỉ tầng 1-2) | 242,2 ms | 289,8 ms | 247,6 ms | 258,8 ms | 2328,5 ms |
| Đợt 2, tuần tự, n=50 | 541,4 ms | 646,1 ms | 614,4 ms | 669,0 ms | 2809,8 ms |
| Đợt 2, 3 request đồng thời, n=20 | 705,3 ms | 1373,8 ms | 1061,5 ms | 3742,1 ms | 3742,1 ms |

Với `--concurrency 10` (n=100), script gặp timeout (`httpx.ReadTimeout`, giới hạn mặc định 10 giây) và không hoàn thành.

Hệ thống chậm đi rõ rệt. Đọc mã nguồn xác định hai nguyên nhân ở [`rba_live_features.py`](../backend/app/detection/rba_live_features.py):

1. `_user_events()` lấy toàn bộ lịch sử đăng nhập của tài khoản, không giới hạn số dòng. Tài khoản `alice` dùng làm chuẩn benchmark đã
   tích luỹ 1.422 dòng sau thời gian dài bị dùng lại để test, demo và benchmark; mỗi lần chạy benchmark lại thêm N dòng cho `alice`, nên
   lần chạy sau có xu hướng chậm hơn lần trước (hiệu ứng cộng dồn, không phải nhiễu đo). Với tài khoản mới, truy vấn này rẻ; nhưng độ trễ
   không bị chặn trên theo số lần đăng nhập của một tài khoản, đây là rủi ro mở rộng thật với tài khoản dùng lâu năm.
2. Truy vấn đếm toàn cục cho đặc trưng độ hiếm (`GlobalCountsCache`) quét toàn bảng `login_events` mỗi khi bộ nhớ đệm (TTL 30 giây) hết
   hạn và không có khoá chống nhiều request cùng làm mới: nếu từ 2 request đến đúng lúc bộ nhớ đệm hết hạn, cả hai đều tự quét toàn bảng.
   Điều này khớp với việc độ trễ ở `--concurrency 3` tệ hơn nhiều so với tỉ lệ tuyến tính (trung vị tăng 73% chỉ với 3 request đồng thời,
   p95 tăng gần 6 lần).

Ở đợt này chưa profiling để tách phần đóng góp của hai nguyên nhân trên với chi phí cố định của `hybrid_cp2.predict()` (LightGBM và
Isolation Forest trên 50 đặc trưng) hay chi phí chờ đồng bộ cho lần thử đúng mật khẩu (khoảng 140 ms trung vị, đo riêng ở
[`automated-response.md`](automated-response.md)). `run_detection_pipeline` đã dùng `asyncio.to_thread` nên không chặn event loop.

Hướng xử lý đề xuất ở thời điểm đó: giới hạn `_user_events` theo cửa sổ thời gian hoặc số dòng gần nhất (như `_ip_events`/`_asn_events`
đã giới hạn 24 giờ); thêm khoá hoặc cơ chế "single-flight" cho `GlobalCountsCache`; benchmark bằng tài khoản mới mỗi lần chạy thay vì
dùng lại `alice`.

## 3. Đợt 3: profiling, sửa và đo lại (01/10/2026)

### Cách đo

1. Từng bước của pipeline, trong tiến trình: chạy trực tiếp `_run_detection_pipeline_sync` trên PostgreSQL của môi trường phát triển, bọc
   từng hàm bằng bộ bấm giờ (không dùng cProfile vì nó phóng đại các đoạn gọi hàm Python dày đặc như vòng lặp cây của Isolation Forest).
   Mọi dòng ghi trong lúc đo nằm trong một giao dịch và bị rollback ở cuối, nên trước/sau đo trên cùng trạng thái cơ sở dữ liệu. Con số
   tuyệt đối theo cách này hơi cao hơn vận hành thật (giao dịch lớn, savepoint mỗi lần).
2. Qua HTTP: `scripts/benchmark_login.py`, máy chủ uvicorn, PostgreSQL và Redis chạy bằng Docker, cùng máy (12 CPU logic). Phiên bản trước
   được đo bằng cách tạm đưa mã luồng đăng nhập về commit `07b0463` (`git stash`) rồi khởi động lại máy chủ.

### Chẩn đoán sau profiling

Hai nguyên nhân nêu ở đợt 2 có thật nhưng không phải lớn nhất. Profiling (phiên bản trước, tài khoản `alice` khoảng 1.400 dòng, mỗi lần
đăng nhập thành công) xếp theo mức tốn:

| # | Nguyên nhân | Tốn | Ghi chú |
|---|---|---|---|
| 1 | Tương quan chiến dịch nạp toàn bộ bảng `alerts` vào Python rồi mới lọc | ~140 ms | Chỉ khi lần thử có cảnh báo; tăng tuyến tính theo số cảnh báo tích luỹ (3.500 lúc đo) |
| 2 | Mô hình `hybrid_cp2` chạy 2 lần mỗi lần đăng nhập (một lần lấy xác suất, một lần lấy thành phần dẫn đầu); Isolation Forest của sklearn chấm 1 dòng chậm vì gọi riêng từng cây (200-300 cây) qua joblib; tầng 3 cũng chấm 2 lần (`predict` và `score_samples`) | ~50 ms (chạy 2 lần) + ~50-60 ms (Isolation Forest, tầng 3) | |
| 3 | `DbGlobalStats` (luật nhà mạng hiếm) được dựng mới mỗi lần chấm nên TTL của bộ nhớ đệm vô dụng, quét toàn bảng ở mọi lần đăng nhập có ASN; còn đếm cả chính lần thử đang chấm (lệch với replay lúc hiệu chỉnh, nơi thống kê chỉ cập nhật sau khi chấm) | 13-22 ms | Đợt 2 chưa phát hiện |
| 4 | Lịch sử tài khoản nạp toàn bộ vào Python hai lần (rule engine và đặc trưng); cửa sổ IP/ASN 24 giờ nạp từng dòng | ~30 ms (`alice`) | Cửa sổ IP/ASN tăng theo chính lượng tấn công dồn dập từ IP/ASN đó |
| 5 | bcrypt chạy trực tiếp trong hàm `async` `/login`, chặn vòng lặp sự kiện dùng chung, mọi request đồng thời xếp hàng chờ nhau | ~230 ms × số request đang chờ | Lý do chính khiến 10 request đồng thời mất 3-5 giây; đợt 2 chưa phát hiện |
| 6 | Nhiễu của chính phép đo: script gọi `localhost`; trên Windows "localhost" thử IPv6 (`::1`) trước trong khi uvicorn chỉ nghe IPv4, mỗi kết nối mới mất thêm khoảng 2 giây (đo: 2.073 ms so với 30 ms qua `127.0.0.1`) | ~2 s mỗi kết nối mới | Toàn bộ cột "max" khoảng 2,3-2,9 s và một phần p95 khi đo đồng thời là của máy đo, không phải máy chủ |

### Các thay đổi

- [`login_context.py`](../backend/app/detection/login_context.py) (mới): ngữ cảnh đăng nhập được dựng một lần, dùng chung cho rule engine,
  đặc trưng RBA và độ mới lạ của cảnh báo. Mọi phép đếm do cơ sở dữ liệu thực hiện (`count ... FILTER`, `GROUP BY`), Python chỉ nhận vài con
  số: lịch sử tài khoản gồm 1 truy vấn đếm và 1 truy vấn gom các lần thành công theo 7 thuộc tính; IP và ASN mỗi bên 1 truy vấn đếm. Câu
  lệnh SQL được dựng sẵn một lần khi nạp module (dựng lại cây biểu thức SQLAlchemy ở mỗi lần gọi tốn khoảng 5 ms, nhiều hơn thời gian cơ sở
  dữ liệu thực thi khoảng 1,5 ms). Đặc tả `ml/rba/features.py` đổi sang dạng tổng hợp (`UserHistory`, `InfraStats`) và vẫn được so với
  DuckDB trong các test.
- Một bộ đếm toàn cục (`GlobalCountsCache`) thay cho hai bộ, có khoá: khi hết hạn chỉ một request tính lại, request khác chờ rồi dùng chung.
  Cơ sở dữ liệu gom nhóm sẵn nên mỗi lần tính lại mất khoảng 4-16 ms (350 nhóm thay vì khoảng 4.800 dòng, trước đó khoảng 67 ms). Mốc cắt
  lùi 5 giây để request đồng thời đến lệch thứ tự vẫn dùng chung được; không bao giờ đếm chính lần thử đang chấm.
- Tương quan chiến dịch lọc IP/ASN và cửa sổ thời gian ngay trong SQL.
- Mô hình chạy một lần cho mỗi lần đăng nhập (`HybridMinTail.score_with_trigger`). Isolation Forest (của `hybrid_cp2` và tầng 3) chấm bằng
  [`ml/fast_iforest.py`](../backend/ml/fast_iforest.py), cùng công thức với sklearn nhưng gọi thẳng `tree_.apply`; cách này chỉ được dùng
  khi kiểm tra lúc nạp cho kết quả trùng từng bit với sklearn trên 128 dòng thử, nếu không thì tự quay về sklearn.
- `/login`: bcrypt chạy trong threadpool (thư viện bcrypt nhả GIL khi băm: 8 lần kiểm tra trên 8 luồng nhanh hơn chạy tuần tự 7,2 lần trên
  máy đo).
- Hai lỗi tranh chấp lộ ra khi request đồng thời thật sự chạy song song (trước đó bị bcrypt vô tình xếp hàng): 10 lần đăng nhập đồng thời
  đầu tiên của một tài khoản mới làm 9/10 request lỗi 500 (`UniqueViolation` khoá chính `user_baseline`, máy chủ cắt kết nối). Cách sửa:
  chèn trong SAVEPOINT, nếu trùng thì đọc lại dòng request kia đã ghi; bộ đếm được cộng trong SQL để không mất lượt. Lỗi cùng loại ở chỗ
  chèn mục khoá tự động (ràng buộc duy nhất `kind, value`) được sửa cùng cách.
- `scripts/benchmark_login.py`: dùng tài khoản mới mỗi lần chạy (trước luôn dùng `alice`, tự làm phình lịch sử của chính tài khoản đang đo),
  gọi `127.0.0.1`, dùng User-Agent trình duyệt, thêm `--ip` (qua `X-Forwarded-For`), đếm kết quả theo loại (thành công / OTP / bị khoá) để
  các lần thử bị khoá trả về nhanh không làm số đo đẹp giả tạo.

### Kết quả

Từng lần chạy pipeline trong tiến trình (n=30 mỗi dòng, trung vị ms; cùng trạng thái cơ sở dữ liệu, rollback sau khi đo):

| Khối lượng | Trước khi sửa | Sau khi sửa |
|---|---|---|
| `alice` (khoảng 1.400 dòng lịch sử), IP 127.0.0.1 | 393,8 | 103,8 |
| `alice`, IP Việt Nam (có ASN) | 411,1 | 108,8 |
| Tài khoản mới, IP 127.0.0.1 | 355,9 | 79,2 |
| Tài khoản mới, IP Việt Nam | 164,3 (p95 421,8) | 88,0 |

Sau khi sửa, một lần đăng nhập của tài khoản mới tốn chủ yếu ở: mô hình `hybrid_cp2` khoảng 13 ms, tầng 3 (đặc trưng và chấm) khoảng 16 ms,
ngữ cảnh đăng nhập khoảng 8 ms, rule engine khoảng 6 ms, baseline tầng 2 khoảng 4 ms. Với `alice`, riêng baseline tầng 2 còn khoảng 21 ms
vì vẫn đọc mọi lần thành công để tính giờ đăng nhập trung bình.

Qua HTTP (`127.0.0.1`; tài khoản mới dùng User-Agent chưa từng xuất hiện trong cơ sở dữ liệu; mọi lần chạy 100% đăng nhập thành công; hai
phiên bản có cùng tỉ lệ cảnh báo, tài khoản mới không có cảnh báo nào, `alice` có cảnh báo ở khoảng 97% lần thử):

| Kịch bản | Trước khi sửa: median / p95 / max | Sau khi sửa: median / p95 / max |
|---|---|---|
| Tài khoản mới, tuần tự n=50 | 394,6 / 476,7 / 625,9 ms | 318,9 / 336,5 / 473,7 ms |
| Tài khoản mới, IP Việt Nam, tuần tự n=50 | 394,7 / 560,8 / 622,0 ms | 323,0 / 338,1 / 355,3 ms |
| `alice` (khoảng 1.900 dòng lúc đo), tuần tự n=50 | 688,6 / 772,1 / 787,7 ms | 349,1 / 429,3 / 471,5 ms |
| Tài khoản mới, 10 request đồng thời, n=100 | 2.659 / 4.992 / 5.526 ms | 542 / 855 / 1.639 ms |
| `alice`, 10 request đồng thời, n=100 | 5.312 / 6.553 / 6.780 ms | 839 / 2.888 / 4.235 ms |

Không có timeout ở cả hai phiên bản trong lượt đo này (timeout ở `--concurrency 10` từng gặp khi còn đo qua `localhost`). Log máy chủ của
phiên bản sau khi sửa không có lỗi nào trong toàn bộ lượt đo.

### Bảo đảm không đổi hành vi phát hiện

- `tests/test_login_context.py`: khoảng 260 lần thử ngẫu nhiên (hạt giống cố định, có đợt dồn dập, thuộc tính thiếu, nhiều phiên bản trình
  duyệt cùng họ): cả 50 đặc trưng bằng tuyệt đối với đặc tả ở mọi lần đăng nhập; `AccountHistory` của rule engine và độ mới lạ của cảnh báo
  bằng tuyệt đối với mã trước đó (giữ lại trong test làm chuẩn so sánh).
- Trên PostgreSQL của môi trường phát triển: tính lại 50 lần đăng nhập đã lưu bằng mã cũ (lấy từ Git) và mã mới, 50/50 lần có 50 đặc trưng
  giống hệt, xác suất học máy giống hệt và khớp đúng điểm đã lưu lúc chạy.
- Lượt đo đầu tiên trong ngày cho thấy phiên bản cũ yêu cầu OTP 22/50 lần còn phiên bản mới 0 lần, nhưng nguyên nhân không nằm ở thay đổi
  này: lượt đo phiên bản cũ chạy khi User-Agent Chrome 124 của benchmark chưa từng xuất hiện trong cơ sở dữ liệu (bị chấm là hiếm), lượt
  đo phiên bản mới chạy sau khi User-Agent đó đã xuất hiện 350 lần; tính lại chính các lần thử đó bằng mã mới cho đúng điểm cũ. Vì vậy bảng
  HTTP ở trên dùng User-Agent chưa từng xuất hiện cho cả hai phiên bản. Bản thân hiện tượng (tài khoản mới đăng nhập dồn dập bằng một trình
  duyệt hiếm bị yêu cầu OTP) là một ca báo nhầm cần đo.

### Giới hạn còn lại

- bcrypt khoảng 230 ms mỗi lần là chi phí bảo mật có chủ ý: trung vị tuần tự khoảng 320 ms xấp xỉ bcrypt cộng khoảng 80 ms pipeline.
- Đuôi dài khi nhiều request đồng thời vào cùng một tài khoản có lịch sử dài và có cảnh báo (`alice`: p95 2,2-2,9 s, max khoảng 4,2 s qua
  hai lượt đo). Nguyên nhân không phải khoá cơ sở dữ liệu: theo dõi `pg_stat_activity` mỗi 50 ms trong cả lượt đo cho thấy 0 lần backend
  chờ khoá. Giả thuyết chưa xác minh là tranh chấp GIL, vì pipeline là mã Python dùng CPU và 10 luồng dùng chung một GIL. Hướng xử lý
  thường gặp là chạy nhiều worker uvicorn, nhưng WebSocket hiện chỉ phát cảnh báo trong một tiến trình nên cần pub/sub trước.
- Baseline tầng 2 vẫn đọc mọi lần thành công của tài khoản (khoảng 21 ms với `alice`); tầng 2 sau đó đã được thay bằng luật của rule
  engine.
- Bộ đếm toàn cục vẫn quét toàn bảng (trong cơ sở dữ liệu) mỗi 30 giây thời gian sự kiện; ở quy mô rất lớn cần bộ đếm cộng dồn lưu riêng.
- Truy vấn ASN 24 giờ đi qua chỉ mục chỉ có cột `asn`; với nhà mạng chiếm phần lớn lưu lượng, chỉ mục `(asn, created_at)` sẽ biến truy vấn
  thành quét theo khoảng thời gian. Chưa thêm vì chưa cần ở quy mô hiện tại và cần migration.
- Lỗi cơ sở dữ liệu bên trong các khối `try/except` "cô lập" của pipeline làm hỏng cả giao dịch trên PostgreSQL, nên lần commit cuối vẫn
  lỗi; khi đó "cô lập" chỉ đúng với lỗi Python. Lỗi này về sau đã được sửa bằng cách cho mỗi khối một SAVEPOINT.
- Phát hiện bảo mật (đã sửa, [`security-review.md`](security-review.md)): `/login` không chạy bcrypt khi tên đăng nhập không tồn tại, nên
  thời gian phản hồi (vài ms so với khoảng 230 ms) làm lộ tài khoản nào có thật dù thông báo lỗi giống hệt nhau. Nay tên không tồn tại được
  so với một hash giả cùng độ khó (`check_password`).
- Benchmark tạo tài khoản `bench_*` trong cơ sở dữ liệu phát triển ở mỗi lần chạy và không tự xoá (tên được in ra để tra log). Dữ liệu
  benchmark của đợt này (24 tài khoản `bench_*`, 1.150 lần đăng nhập của `alice`) đã được xoá khỏi cơ sở dữ liệu phát triển ngày
  03/10/2026; các lần đo sau dùng bản sao cơ sở dữ liệu tạm và rollback.

## 4. Đợt 4: đo lại sau khi viết lại pipeline (03/10/2026)

Đo trong tiến trình thời gian chạy `_run_detection_pipeline_sync` của hai phiên bản trên cùng một bản sao cơ sở dữ liệu phát triển (khôi
phục từ bản sao lưu vào cơ sở dữ liệu tạm, mọi thay đổi rollback, Redis db riêng), 30 lần mỗi khối lượng, hai lượt xen kẽ; bảng đầy đủ ở
[`testing.md`](testing.md) mục 4. Chênh lệch giữa hai phiên bản trong cùng lượt là 0-15 ms, nhỏ hơn dao động giữa hai lượt (khoảng 12 ms ở
cả hai phiên bản), nên không đo được thay đổi độ trễ. Trung vị khoảng 100-120 ms mỗi lần, cao hơn mức 79-104 ms của đợt 3 vì cơ sở dữ liệu
khi đó chứa dữ liệu benchmark khác; không so trực tiếp hai đợt đo trên hai bộ dữ liệu khác nhau. Lần đo trên PostgreSQL này cũng làm lộ
một lỗi: tên họ tấn công dài 67 ký tự vượt độ dài cột 64 (đã sửa).
