# Bộ chấm điểm kết hợp (hybrid risk engine): hiệu chỉnh trên RBA

> Báo cáo thực nghiệm theo giai đoạn: thiết kế và số đo được ghi tại thời điểm thực hiện, hệ thống đã thay đổi sau đó. Mô tả hệ thống
> hiện hành: [`architecture.md`](architecture.md).

> Tệp được sinh tự động bởi `python -m ml.rba.hybrid_calibrate`; chỉnh sửa thủ công sẽ bị ghi đè khi chạy lại. Mã: [`hybrid_calibrate.py`](../backend/ml/rba/hybrid_calibrate.py), bộ gộp dùng lúc chấm điểm: [`app/detection/hybrid/combine.py`](../backend/app/detection/hybrid/combine.py). Hồ sơ: [`profiles/rba_calibrated.json`](../backend/app/detection/hybrid/profiles/rba_calibrated.json).

> Về sau, trọng số các luật RBA không đo được (hoặc ra 0% vì mẫu nhỏ) được đo lại trên bộ kịch bản có nhãn, bảng ở [`calibration.md#trong-so-luat`](calibration.md#trong-so-luat); trọng số ở mục 2 dưới đây là số đo trên RBA. Chạy lại script này giữ các trọng số `source = corpus_mr24*` trong hồ sơ.

## 1. Cách làm

- Điểm = noisy-OR có trọng số của ba nguồn: xác suất mô hình `hybrid_cp2` đã hiệu chỉnh (hồi quy isotonic trên `attack_ip/val`), xác suất gộp của các luật không thuộc nhóm danh tiếng, xác suất gộp của nhóm "Danh tiếng hạ tầng" (Tor/datacenter/VPN/blocklist, lấy MAX trong nhóm vì cùng mô tả một IP). `P = 1 − (1−p_ml)(1−p_luật)(1−p_danh_tiếng)`; luật xác định mang hành động tối thiểu (`RuleSpec.min_action`: `brute_force`/`credential_stuffing`/`impossible_travel` → `alert`, `success_after_failures` → `step_up`, `blocklist_hit` → `lock`; thêm `password_spray_slow` → `alert`, và lần khớp phạm vi ASN không ép; thêm `otp_guessing` → `lock`, `blocked_retry` → `step_up`; thêm `anonymizer_new_device` → `step_up`), khớp ở chế độ `enforce` thì hành động ít nhất là mức đó và điểm hiển thị được nâng lên ngưỡng của mức đó; xác suất của bằng chứng không đổi. Trước đây chỉ `blocklist_hit` có cơ chế này ("ghi đè": điểm 100, `lock`).
- Trọng số một luật = độ chính xác đo trên `val` khi luật khớp ở bậc mặc định của sổ đăng ký (dùng lại `levels.parquet`, không replay lại): "nếu chỉ một mình luật này khớp, khả năng đúng là bao nhiêu", dùng làm bằng chứng độc lập trong noisy-OR. Khác câu hỏi đã trả lời ("luật cộng thêm bao nhiêu recall khi đã có mô hình", câu trả lời gần 0), ở đây là độ tin cậy của luật khi đứng một mình, dùng để giải thích cảnh báo.
- Luật `shadow` (`country_hop`, `rare_network_login`, `regular_rhythm`, `datacenter_ip`, `vpn_ip`) vẫn là bằng chứng đầy đủ ở đây; chế độ shadow nghĩa là luật không được ép hành động tối thiểu (trước đây tài liệu ghi "shadow chỉ quyết định rule engine có tự tạo cảnh báo hay không", không đúng trên luồng thật, nơi chỉ hybrid tạo cảnh báo).
- Ngưỡng hành động (0-100): chọn trên đăng nhập hợp lệ thành công của `val` cho ba FPR mục tiêu đặt trước, 1% (`alert`) và 0,1% (`step_up`) trùng hai ngưỡng vận hành đã công bố của `hybrid_cp2` (model-card-rba.md); 0,01% (`lock`) là mức mới, chặt hơn, cho khoá tạm.

Chất lượng hiệu chỉnh mô hình (n=199,114 dòng val, tỉ lệ tấn công 8.399%): Brier sau hiệu chỉnh 0.0607 so với đoán theo tỉ lệ trung bình 0.0769 (thấp hơn = tốt hơn).

Ngưỡng hành động: `alert_at` = 32, `step_up_at` = 58, `lock_at` = 70 (thang 0-100).

## 2. Trọng số từng luật

| Luật | Nhóm | Trọng số | Đo được trên RBA? | n (dòng khớp ở val) |
|---|---|---|---|---|
| `brute_force` | Đoán và dò mật khẩu | 10.1% [0.0%-26.3%] | có | 275 |
| `credential_stuffing` | Đoán và dò mật khẩu | 34.6% [30.2%-40.0%] | có | 7,111 |
| `password_spray_slow` | Đoán và dò mật khẩu | 10.2% [7.6%-13.3%] | có | 7,289 |
| `distributed_bruteforce` | Đoán và dò mật khẩu | 0.0% [0.0%-0.0%] | có | 2 |
| `success_after_failures` | Đoán và dò mật khẩu | 0.0% [0.0%-0.0%] | có | 40 |
| `ua_rotation` | Tự động hoá | 5.0% | không (giá trị đặt trước) | 0 |
| `dormant_account_login` | Ngữ cảnh tài khoản | 2.5% [1.6%-3.6%] | có | 10,380 |
| `rare_network_login` | Ngữ cảnh tài khoản | 2.6% [0.3%-5.2%] | có | 1,874 |
| `multi_context_simultaneous` | Ngữ cảnh tài khoản | 0.0% [0.0%-0.0%] | có | 96 |
| `country_hop` | Ngữ cảnh tài khoản | 0.0% [0.0%-0.0%] | có | 58 |
| `bot_user_agent` | Tự động hoá | 5.0% | không (giá trị đặt trước) | 0 |
| `scripted_client` | Tự động hoá | 5.0% | không (giá trị đặt trước) | 0 |
| `username_enumeration` | Đoán và dò mật khẩu | 5.0% | không (giá trị đặt trước) | 0 |
| `regular_rhythm` | Tự động hoá | 5.0% | không (giá trị đặt trước) | 0 |
| `impossible_travel` | Ngữ cảnh tài khoản | 5.0% | không (giá trị đặt trước) | 0 |
| `tor_exit` | Danh tiếng hạ tầng | 5.0% | không (giá trị đặt trước) | 0 |
| `datacenter_ip` | Danh tiếng hạ tầng | 5.0% | không (giá trị đặt trước) | 0 |
| `vpn_ip` | Danh tiếng hạ tầng | 5.0% | không (giá trị đặt trước) | 0 |
| `blocklist_hit` | Danh tiếng hạ tầng | 5.0% | không (giá trị đặt trước) | 0 |

## 3. Chuyển miền (val → test/late trong RBA; xem thêm mục 4 cho kẻ tấn công mô phỏng)

Recall "≥ mức" = tỉ lệ (trọng số) dòng dương tính đạt hành động đó hoặc chặt hơn; ngưỡng chọn trên val, áp thẳng sang test/late/ATO, không hiệu chỉnh lại.

So sánh phải công bằng: điểm gộp luôn ≥ điểm chỉ-ML tại mọi dòng (bằng chứng luật chỉ cộng thêm xác suất), nên so ở cùng một ngưỡng tuyệt đối luôn có lợi máy móc cho bộ gộp, không phải bằng chứng luật có ích (bài học từ [`rule-ml-overlap.md`](rule-ml-overlap.md)). Vì vậy cột "Chỉ ML" dưới đây dùng ngưỡng riêng của một mình mô hình, hiệu chỉnh ở cùng ba FPR mục tiêu trên val (`alert_at`=30, `step_up_at`=57, `lock_at`=70, khác ngưỡng triển khai thật ở mục 1), không phải ngưỡng gộp, so sánh này mới trả lời được "luật có thêm giá trị ngoài việc chỉ nới ngưỡng mô hình" hay không.

### `attack_ip/test` (n dương = 5,709)

| Bộ | ≥ alert | ≥ step_up | = lock |
|---|---|---|---|
| Gộp (luật + ML, ngưỡng triển khai) | 43.4% [41.0%-45.9%] | 4.1% [2.5%-6.0%] | 2.2% [1.1%-3.6%] |
| Chỉ ML (ngưỡng riêng, cùng FPR mục tiêu) | 11.7% [8.1%-15.5%] | 4.0% [2.4%-5.9%] | 2.2% [1.1%-3.6%] |

### `attack_ip/late` (n dương = 7,137)

| Bộ | ≥ alert | ≥ step_up | = lock |
|---|---|---|---|
| Gộp (luật + ML, ngưỡng triển khai) | 46.1% [44.0%-48.2%] | 2.1% [1.3%-3.2%] | 1.2% [0.6%-1.9%] |
| Chỉ ML (ngưỡng riêng, cùng FPR mục tiêu) | 6.7% [4.8%-9.1%] | 2.2% [1.2%-3.3%] | 1.2% [0.6%-1.9%] |

### `ato/future` (n dương = 38)

| Bộ | ≥ alert | ≥ step_up | = lock |
|---|---|---|---|
| Gộp (luật + ML, ngưỡng triển khai) | 36.8% [22.3%-50.0%] | 7.9% [0.0%-15.8%] | 0.0% [0.0%-0.0%] |
| Chỉ ML (ngưỡng riêng, cùng FPR mục tiêu) | 31.6% [18.4%-47.4%] | 7.9% [0.0%-15.8%] | 0.0% [0.0%-0.0%] |

### `ato/all` (n dương = 130)

| Bộ | ≥ alert | ≥ step_up | = lock |
|---|---|---|---|
| Gộp (luật + ML, ngưỡng triển khai) | 29.2% [21.5%-36.4%] | 6.9% [3.0%-11.6%] | 0.0% [0.0%-0.0%] |
| Chỉ ML (ngưỡng riêng, cùng FPR mục tiêu) | 26.2% [18.6%-34.0%] | 6.2% [2.3%-10.9%] | 0.0% [0.0%-0.0%] |

Vì sao kết quả này khác kết luận của [`rule-ml-overlap.md`](rule-ml-overlap.md) (gộp không tăng recall ở cùng ngân sách báo nhầm)? Báo
cáo đó so hai bộ luật cực đoan: mặc định (union thô, ngân sách báo nhầm ~18,6%, quá lớn để so công bằng) và đã tinh chỉnh riêng lẻ theo ngân sách 5/10.000 (mỗi luật gần như không còn recall một mình: bộ `tuned_enforce` chỉ 0,3% recall đứng riêng). Đây khác: dùng nguyên luật mặc định (nhiều recall hơn hẳn khi đứng riêng) nhưng không lấy union thô, mỗi luật đóng góp theo đúng độ chính xác đo được (trọng số nhỏ với luật ồn), rồi ngưỡng của điểm gộp (không phải của từng luật) được hiệu chỉnh để tự nó đạt đúng 1%/0,1%/0,01% FPR. Nhờ vậy ở mức `alert` (ngân sách lỏng nhất), phần recall thêm từ luật là thật (không chỉ vì union thô đốt ngân sách): 43,4% so với 11,7% trên `attack_ip/test`. Ở mức `step_up`/`lock` (ngân sách chặt), phần thêm gần như biến mất, khớp với một khi điểm ML đã đủ cao, thêm bằng chứng luật hiếm khi đổi kết quả.

## 4. Kẻ tấn công mô phỏng, cận dưới (chỉ thành phần ML)

Rule engine chưa từng chạy trên dòng kẻ tấn công mô phỏng (chúng không nằm trong luồng sự kiện đã replay ở [`rule-tuning.md`](rule-tuning.md)); số dưới đây giả định không luật nào khớp, nên là cận dưới của tỉ lệ đạt mỗi hành động, bằng chứng thật (nếu có) chỉ làm tăng, không giảm. Dùng ngưỡng triển khai thật ở mục 1 (không phải ngưỡng riêng của mục 3): câu hỏi ở đây là "hệ thống thật sẽ làm gì", không phải so sánh công bằng luật/ML.

| Loại | n | allow | alert | step_up | lock |
|---|---|---|---|---|---|
| `naive` | 2,000 | 68.0% | 13.9% | 11.2% | 6.9% |
| `vpn` | 1,995 | 77.2% | 11.1% | 8.7% | 3.0% |
| `targeted` | 1,916 | 93.4% | 4.8% | 1.8% | 0.0% |

## 5. Giới hạn

- Trọng số luật hiệu chỉnh với luật ở cấu hình mặc định của sổ đăng ký, không phải hồ sơ đã tinh chỉnh (xem [`rule-tuning.md`](rule-tuning.md)); nếu đổi cấu hình luật thì trọng số cần hiệu chỉnh lại.
- Bốn luật nhóm "Danh tiếng hạ tầng" và ba luật khác (`username_enumeration`, `regular_rhythm`, `impossible_travel`) không đánh giá được trên RBA (IP tổng hợp, không toạ độ, tên không tồn tại bị gộp, [`rule-tuning.md`](rule-tuning.md) mục 6): trọng số của chúng là giá trị đặt trước, và trong mọi số đo ở mục 3-4, thành phần "danh tiếng" luôn bằng 0 (không có dòng RBA nào để bốn luật đó khớp).
- Hành động tối thiểu (gồm `blocklist_hit` → `lock`) không kiểm được trên RBA (blocklist rỗng, không toạ độ khi replay), kiểm bằng unit test tổng hợp (`tests/test_hybrid_combine.py`) và qua pipeline thật (`tests/test_pipeline_mr21.py`).
- Chuyển miền sang "live" (log thật của web app mẫu) chưa làm được: cần pipeline tính đặc trưng RBA và chạy rule engine trên `login_events`, việc đó thuộc bước tích hợp vào luồng đăng nhập ([`architecture-history.md#tich-hop`](architecture-history.md#tich-hop)).
- 38 ATO tương lai đã bị nhìn (chỉ xác nhận, không phải kiểm định độc lập); ATO của RBA có đặc điểm nhân tạo (nhà mạng hiếm, xem `rare_network_login`).

## 6. Mật khẩu đúng: tối đa xác thực thêm

Điểm và hành động ở các mục trên là mức rủi ro thuần. Khi chạy thật, pipeline áp thêm một chính sách phản ứng
(`password_ok` trong `app/detection/hybrid/combine.py`): lần thử nhập đúng mật khẩu mà điểm chạm ngưỡng khoá thì chỉ yêu cầu
xác thực thêm (OTP), trừ khi có bằng chứng mạnh: luật có hành động tối thiểu là khoá (`otp_guessing`, `blocklist_hit`) hoặc
`tor_exit` ở chế độ bật.

Lý do (đo trên demo ngày 29/11/2026): trước khi có chính sách này, chủ tài khoản gõ sai 3 lần rồi nhập đúng bị khoá 30 phút (điểm
79); bị khoá rồi bấm thử lại 10 lần, được mở khoá thì lần nhập đúng kế tiếp bị khoá tiếp (điểm 81), trái với ghi chú thiết kế
của `blocked_retry` ("ép xác thực thêm chứ không khoá lại"); đăng nhập đúng 8 lần trong 10 phút cũng bị khoá (điểm 70). Người
nhập đúng mật khẩu có thể chính là chủ tài khoản; OTP chặn được kẻ chỉ có mật khẩu mà không khoá nhầm chủ tài khoản. Kẻ cứ đoán
mã OTP thì sau 10 lần sai bị `otp_guessing` khoá.

Ngưỡng có hiệu lực sau chính sách này: mật khẩu đúng thì cảnh báo từ 32, OTP từ 58, khoá chỉ khi có bằng chứng mạnh; mật khẩu
sai thì cảnh báo từ 32, khoá từ 58 (xem đoạn dưới). Mốc 70 vẫn là ranh giới mức rủi ro "khoá" trong mọi phép đo ở mục 2-4.

Chiều ngược lại: lần thử nhập sai mật khẩu mà điểm ở mức xác thực thêm (vd nhồi thông tin: 5 tài khoản, 10 lần sai trong 5
phút được 60 điểm) thì không có OTP nào để hỏi, xác thực thêm chỉ còn là một dòng cảnh báo trong khi kẻ tấn công cứ thử tiếp. Hành
động nâng lên khoá và khoá IP nguồn, không khoá tài khoản đang bị thử (tài khoản đó là nạn nhân); điểm hiển thị nâng lên ngưỡng
khoá, cảnh báo ghi "Mật khẩu sai nên không thể hỏi mã OTP: khoá IP nguồn thay cho xác thực thêm".

Khoá ai (`lock_kind_and_value`, `app/detection/response_execution.py`): mọi lần khoá do mật khẩu sai đều chặn IP nguồn, kể cả
khi điểm vượt 70. Trước đây điểm ≥ 70 khoá tài khoản đang bị thử: đo ngày 29/11/2026 bằng `attack-sim/demo_all.py` kịch bản 6, chỉ 2
request sai bằng script là tài khoản `user015` bị khoá 30 phút, kẻ tấn công vẫn tự do thử tài khoản khác. Ngoại lệ vẫn khoá tài khoản:
`distributed_bruteforce` (mỗi IP chỉ vài lần, chặn IP vô ích) và `otp_guessing` (người thử đã có mật khẩu). Mật khẩu đúng với bằng
chứng mạnh thì khoá tài khoản như cũ.

Chính sách không đổi xác suất của bằng chứng; điểm hiển thị hạ xuống ngay dưới ngưỡng khoá để điểm và hành động không mâu thuẫn
(cùng cách nâng điểm khi luật ép mức tối thiểu), và cảnh báo ghi rõ "Mật khẩu đúng nên chỉ yêu cầu xác thực thêm thay vì
khoá". Các phép đo ngoại tuyến ở mục 2-4 gọi bộ gộp không kèm cờ này (`password_ok=None`) nên vẫn là số đo mức rủi ro, không đổi.
