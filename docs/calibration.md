# Hiệu chỉnh và mở rộng hành vi trên bộ kịch bản có nhãn

> Báo cáo thực nghiệm theo giai đoạn: thiết kế và số đo được ghi tại thời điểm thực hiện, hệ thống đã thay đổi sau đó. Mô tả hệ thống
> hiện hành: [`architecture.md`](architecture.md).

Tài liệu gộp bộ kịch bản có nhãn 39 họ và các đợt hiệu chỉnh dùng nó: trọng số luật và mức hành động tối thiểu, độ lệch miền của `hybrid_cp2` cho người dùng Việt Nam, hai đợt mở rộng hành vi và luật kết hợp. Kết quả tổng hợp theo hành vi: [`behavior-coverage-matrix.md`](behavior-coverage-matrix.md).

Các phần:

1. [Bộ kịch bản có nhãn dùng để hiệu chỉnh và đo](#bo-kich-ban)
2. [Hiệu chỉnh lại trọng số luật và mức hành động tối thiểu](#trong-so-luat)
3. [Hiệu chỉnh `hybrid_cp2` cho người dùng Việt Nam và theo dõi sức khoẻ mô hình](#do-lech-mien)
4. [Mở rộng hành vi, đợt 1](#mo-rong-1)
5. [Mở rộng hành vi, đợt 2: đoán mã OTP, cố thử khi đang bị khoá, một IP vào nhiều tài khoản](#mo-rong-2)
6. [Luật kết hợp: đo bốn tổ hợp, giữ một](#luat-ket-hop)

<a id="bo-kich-ban"></a>

## Phần 1. Bộ kịch bản có nhãn dùng để hiệu chỉnh và đo
Đây là dữ liệu tự sinh: các lần đăng nhập do bộ sinh của nhóm tạo ra theo các họ tấn công và họ hợp lệ định nghĩa sẵn; nhãn
đúng theo định nghĩa của chính bộ sinh. Chỉ địa chỉ IP là thật (đối chiếu GeoLite2 trên máy, hoặc lấy từ danh sách tình báo
Tor/datacenter/VPN đã tải). Dùng để hiệu chỉnh và so sánh cấu hình của hệ thống, không phải bằng chứng hiệu quả trên tấn công
thật ngoài đời.

Mã: [`ml/corpus/`](../backend/ml/corpus/), `ip_pools.py` (kho IP), `families.py` (các họ), `run.py` (chạy qua pipeline thật).

```bash
cd backend
venv\Scripts\python.exe -m ml.corpus.run --split both --workers 6   # ~3 phút -> ml/artifacts/corpus/ (không commit)
```

### Thành phần

- 15 họ tấn công: dò mật khẩu (có thể đoán trúng), nhồi thông tin, rải mật khẩu chậm, botnet phân tán, xoay User-Agent,
  dò danh sách tài khoản, di chuyển bất khả thi, tài khoản ngủ đông, mô phỏng tinh vi, proxy cùng nước, thành công sau chuỗi
  sai, đăng nhập qua Tor/datacenter/VPN, client bot/kịch bản, thử từ nhiều quốc gia, nhịp đều như máy.
- 10 họ hợp lệ "khó": dùng theo thói quen, tài khoản mới, gõ sai 1-3 lần, quên mật khẩu (sai 4-6 lần rồi đúng), người
  dùng VPN, văn phòng chung một IP (NAT), đi công tác nước ngoài (thời gian bay hợp lý), thiết bị mới, đổi wifi/4G nhiều nhà
  mạng Việt Nam, đăng nhập ban đêm.
- 30 biến thể mỗi họ mỗi bộ, ngẫu nhiên có seed (nạn nhân, IP, nhịp, số bước, giờ quen, thiết bị); bộ hiệu chỉnh dùng seed
  0-29, bộ đánh giá seed 1000-1029, không giao nhau. Tổng: 2 × 750 biến thể, ~4.700 lần thử mỗi bộ.
- Nhãn từng lần thử: lần thử của kẻ tấn công = độc hại; lần thử của chính chủ (kể cả trong kịch bản tấn công) = hợp lệ.
- Thời gian: tính bằng giây so với 00:00 UTC của "ngày đo"; lịch sử thói quen nằm ở các ngày trước (giây âm), được ghi
  thẳng như lần đăng nhập thành công thật, không qua pipeline và không được chấm.
- Ngưỡng của các họ chọn quanh ngưỡng thật của luật và có cả biến thể dưới ngưỡng, để đo hệ thống bắt được bao nhiêu chứ
  không dựng kịch bản chắc chắn bị bắt.
- Kho IP thật (13 kho × 30 IP): FPT, VNPT, Viettel (đúng ASN, nhiều tỉnh thành), Mỹ, Singapore, Thái Lan, Hàn Quốc, Trung
  Quốc, Đức, Nga, Tor exit, datacenter, VPN.
- Mỗi lần thử ghi: hành động, điểm, luật đã khớp (kèm shadow), xác suất `hybrid_cp2` và `ml_geo`, luật đã ép hành động -
  đủ để tính lại điểm với trọng số/ngưỡng khác mà không chạy lại pipeline.

### Số đo nền (cấu hình trước khi hiệu chỉnh)

| | Bộ hiệu chỉnh | Bộ đánh giá |
|---|---|---|
| Lần thử hợp lệ bị cảnh báo trở lên | **31,4%** (406/1.291) | **33,5%** (443/1.321) |
| AUC `hybrid_cp2` (độc hại vs hợp lệ, mọi lần thử) | **0,234** | **0,228** |
| AUC `ml_geo` (lần thử đã qua cổng cold-start) | 0,932 | 0,922 |
| AUC điểm cuối | 0,650 | 0,639 |

- Báo nhầm rất cao trên lưu lượng hợp lệ khó: VPN 100% lần thử, đi công tác 56-65%, thiết bị mới 51-57%, gõ sai 33-41%,
  văn phòng NAT 32%, cả dùng theo thói quen 14-18%. Ba phần tư số báo nhầm do `hybrid_cp2` một mình vượt ngưỡng.
- `hybrid_cp2` trông như ngược chiều trên lưu lượng kiểu Việt Nam: trung vị 0,29 cho lần thử hợp lệ, 0,06 cho lần thử tấn
  công. Đính chính ([`calibration.md#do-lech-mien`](calibration.md#do-lech-mien)): AUC 0,23 là nghịch lý Simpson, tách theo kết
  quả đăng nhập thì AUC 0,88 (thành công) và 0,94 (thất bại). Lần thất bại (đa số là tấn công) chỉ được 1/3 thành phần chấm nên
  điểm thấp; lần thành công (đa số hợp lệ) được cả 3 thành phần chấm và bị lệch miền (mạng Việt Nam hiếm trong RBA). Phần phát hiện tấn công hiện đến chủ yếu từ
  `ml_geo` (~85% số lần thử tấn công bị cảnh báo).
- Vì nền báo nhầm cao, tỉ lệ "phát hiện" của các họ tấn công (đa số 100%) chưa có ý nghĩa, kể cả "mô phỏng tinh vi", vốn
  thiết kế để khó, cũng 100%. Cần hạ báo nhầm trước rồi đo lại trên bộ đánh giá; việc này được làm ở [`calibration.md#trong-so-luat`](calibration.md#trong-so-luat) và
  [`calibration.md#do-lech-mien`](calibration.md#do-lech-mien).

### Mở rộng lần 1 (29 họ)

Thêm 2 họ tấn công (`distributed_botnet_local`: botnet IP Việt Nam nhiều nhà mạng; `login_burst`, đăng nhập thành công dồn dập) và
2 họ hợp lệ khó (`relogin`: đăng nhập lại 2-8 lần liền; `office_nat_day`, 15-25 nhân viên sau một NAT cả ngày, nhiều người gõ sai
một lần): 29 họ, 870 biến thể mỗi phần. Bản chạy mở rộng ghi ra `ml/artifacts/corpus/mr27/`, bản trước (`ml/artifacts/corpus/*.jsonl`)
giữ nguyên vì số "trước" dựa trên nó. Mỗi luật khớp ghi thêm cờ `forces`. Số đo: [`calibration.md#mo-rong-1`](calibration.md#mo-rong-1).

### Mở rộng lần 2 (36 họ)

Thêm 3 họ tấn công (`otp_guessing`, `locked_hammering`, `account_checker`) và 4 họ hợp lệ khó (`otp_typo`, `locked_owner`, `training_lab`,
`event_wifi`): 36 họ, 1.080 biến thể mỗi phần. Bước mới `kind="otp_fail"` (gửi sai mã OTP), khoá dựng sẵn `Variant.locks`; bộ chạy tái hiện
cửa `/login` bằng chính `app/detection/gate.py`, hai chế độ `--gate setup` (chỉ khoá dựng sẵn chặn ở cửa, đo "vững") và `--gate full`
(mọi khoá chặn: như chạy thật). Phép đo chỉ tính lần thử được chấm (bỏ bước OTP và lần bị cửa từ chối). Bản chạy: `ml/artifacts/corpus/mr28/`,
`mr28_full/`. Số đo: [`calibration.md#mo-rong-2`](calibration.md#mo-rong-2).

### Mở rộng lần 3 (39 họ)

Thêm 1 họ tấn công (`vn_vps_takeover`: kẻ có mật khẩu dùng VPS đặt ở Việt Nam) và 2 họ hợp lệ khó (`vpn_typo`, `vpn_new_device`): 39 họ,
1.170 biến thể mỗi phần. Kho IP mới `datacenter_vn` (dải datacenter của danh sách threat_intel mà GeoLite đặt ở Việt Nam; có thể không có thành
phố). Bản chạy: `ml/artifacts/corpus/mr29/`, `mr29_full/`. Số đo: [`calibration.md#luat-ket-hop`](calibration.md#luat-ket-hop).

### Giới hạn

- Hành vi của kẻ tấn công và người dùng do nhóm định nghĩa: ví dụ kẻ tấn công thường dùng IP nước ngoài/ẩn danh, người dùng
  ở Việt Nam. Thứ tự AUC ở trên phản ánh một phần chính lựa chọn đó. Hiệu chỉnh trên bộ hiệu chỉnh, báo số trên bộ đánh giá
  (seed khác) để tránh tự chấm điểm cho mình; cả hai vẫn cùng một bộ sinh.
- Kho IP phụ thuộc phiên bản GeoLite trên máy; từng IP đã dùng được ghi kèm quốc gia/ASN trong kết quả.
- Không có người dùng hợp lệ sống lâu dài ở nước ngoài; IP tấn công Việt Nam chỉ chiếm khoảng một phần ba số kẻ tấn công có
  lựa chọn nguồn. Ở bản đầu chưa có họ riêng cho botnet hoàn toàn trong nước; lần mở rộng 1 bổ sung họ
  `distributed_botnet_local`.

<a id="trong-so-luat"></a>

## Phần 2. Hiệu chỉnh lại trọng số luật và mức hành động tối thiểu
Mã: [`backend/ml/corpus/calibrate_rules.py`](../backend/ml/corpus/calibrate_rules.py) · hồ sơ đang dùng:
[`rba_calibrated.json`](../backend/app/detection/hybrid/profiles/rba_calibrated.json) · test:
[`test_rule_recalibration.py`](../backend/tests/test_rule_recalibration.py) · dữ liệu: bộ kịch bản có nhãn ([`calibration.md#bo-kich-ban`](calibration.md#bo-kich-ban),
dữ liệu tự sinh, đo trên bộ hiệu chỉnh seed 0-29, báo số trên bộ đánh giá seed 1000-1029).

```
cd backend
venv\Scripts\python.exe -m ml.corpus.calibrate_rules          # in bảng + ghi ml/artifacts/corpus/mr25_report.json
venv\Scripts\python.exe -m ml.corpus.calibrate_rules --write  # và ghi trọng số vào hồ sơ đang dùng
```

### 1. Cách đo

- Giữ trọng số RBA cho 5 luật đo hợp lệ trên RBA (`brute_force`, `credential_stuffing`, `password_spray_slow`,
  `dormant_account_login`, `rare_network_login`). Đo lại các luật RBA không đo được (mặc định 5%) hoặc ra 0% vì mẫu quá nhỏ.
- Không dùng độ chính xác thô trên bộ kịch bản có nhãn: tỉ lệ tấn công ở đó (khoảng 70% lần thử) do nhóm chọn, sẽ thổi phồng trọng số. Đo
  tỉ số khả năng LR = P(khớp | độc hại) / P(khớp | hợp lệ) (cộng 0,5 mỗi ô), rồi đổi về cùng thang với trọng số RBA:
  w = π·LR / (π·LR + 1 − π), π = 8,40% (tỉ lệ lần thử từ IP tấn công, trọng số dân số, val RBA bỏ warm-up, đúng khung
  đo độ chính xác). Luật khớp như nhau ở hai phía thì w = π đúng bằng "không mang thông tin". Bản đầu dùng
  π = 6,32% (sai khung dữ liệu), sửa: 10 trọng số bị trần không đổi, `success_after_failures` 0,041 → 0,055,
  `vpn_ip` 0,203 → 0,257; bảng và số dưới đây là bản đã sửa.
- Khoảng tin cậy 95%: bootstrap 500 lần theo biến thể (các lần thử trong một biến thể không độc lập).
- Luật khớp < 20 lần trên bộ hiệu chỉnh giữ trọng số cũ (`multi_context_simultaneous`, `blocklist_hit`).
- Hai trần, đặt theo ngưỡng hành động (cùng kiểu trần 0,382 của `ml_geo`), không phải số chọn tay:
  - Mọi trọng số đo trên bộ tự dựng ≤ 0,57 (ngay dưới `step_up`): một mình luật chỉ đủ cảnh báo. 10 luật không khớp lần
    thử hợp lệ nào nên LR chỉ bị chặn bởi cỡ mẫu (~1.300 lần thử hợp lệ) và ra 0,75-0,99, con số đó nói "luật mạnh trên kịch
    bản nhóm tự dựng", không chứng minh được báo nhầm thật < 1/1.300. Để nguyên thì một luật có thể tự khoá người dùng (ví dụ di
    chuyển bất khả thi: VPN bật/tắt là nguồn báo nhầm kinh điển của luật này).
  - `datacenter_ip`, `vpn_ip` ≤ 0,31 (ngay dưới `alert`): một mình loại IP không đủ cảnh báo. Luật kết hợp `anonymizer_new_device` về
    sau cũng giữ ở mức này vì phần "thiết bị mới" của nó đã được mô hình tính ([`calibration.md#luat-ket-hop`](calibration.md#luat-ket-hop)). Tử số LR ("bao nhiêu phần
    tấn công đi qua datacenter") do nhóm chọn khi dựng họ tấn công; VPN công ty/đám mây là chuyện thường của người dùng thật.
- Nhóm danh tiếng gộp bằng max (trước là noisy-OR): Tor/datacenter/VPN/blocklist là thuộc tính của cùng một IP, 43/56 lần
  thử VPN hợp lệ ở bộ hiệu chỉnh khớp cả `vpn_ip` lẫn `datacenter_ip`. Cùng lập luận "hai mô hình gộp bằng max".
- Đánh giá "sau" bằng cách phát lại mọi lần thử của bộ đánh giá qua đúng `combine_risk` (luật đã khớp và xác suất hai mô hình đã ghi
  sẵn ở lần chạy bộ kịch bản trước). Kiểm tra độ trung thực: phát lại với cấu hình của lần chạy đó cho đúng hành động thật ở 4.738/4.756
  lần thử; 18 lần khác đều là lần khớp ≥ 2 luật danh tiếng (đúng thay đổi max ở trên), không có khác biệt nào không giải thích được.

### 2. Trọng số trước / sau

| Luật | Trước (nguồn) | LR → w đo được | KTC 95% | Sau | Khớp ở bộ đánh giá: độc hại / hợp lệ |
|---|---|---|---|---|---|
| `brute_force` | 0,101 (rba) | - | 0,00-0,26 | **0,101** rba | 489 / 25 |
| `credential_stuffing` | 0,346 (rba) | - | 0,30-0,40 | **0,346** rba | 339 / 0 |
| `password_spray_slow` | 0,102 (rba) | - | 0,08-0,13 | **0,102** rba | 231 / 0 |
| `distributed_bruteforce` | 0 (rba, n = 2) | 0,899 | 0,84-0,93 | **0,570** trần | 125 / 0 |
| `username_enumeration` | 0,05 (mặc định) | 0,944 | 0,91-0,96 | **0,570** trần | 243 / 0 |
| `success_after_failures` | 0 (rba) | 0,055 | 0,03-0,09 | **0,055** | 43 / 20 |
| `bot_user_agent` | 0,05 (mặc định) | 0,752 | 0,57-0,84 | **0,570** trần | 21 / 0 |
| `scripted_client` | 0,05 (mặc định) | 0,985 | 0,98-0,99 | **0,570** trần | 1.001 / 0 |
| `ua_rotation` | 0,05 (mặc định) | 0,892 | 0,84-0,92 | **0,570** trần | 85 / 0 |
| `regular_rhythm` | 0,05 (mặc định) | 0,855 | 0,79-0,89 | **0,570** trần | 76 / 0 |
| `impossible_travel` | 0,05 (mặc định) | 0,965 | 0,95-0,97 | **0,570** trần | 395 / 0 |
| `multi_context_simultaneous` | 0 (rba) | - (< 20 lần khớp) | - | **0** rba | 3 / 0 |
| `country_hop` | 0 (rba) | 0,956 | 0,94-0,97 | **0,570** trần | 300 / 0 |
| `dormant_account_login` | 0,025 (rba) | - | 0,02-0,04 | **0,025** rba | 24 / 0 |
| `rare_network_login` | 0,026 (rba) | - | 0,00-0,05 | **0,026** rba | 0 / 0 |
| `tor_exit` | 0,05 (mặc định) | 0,966 | 0,95-0,97 | **0,570** trần | 517 / 0 |
| `datacenter_ip` | 0,05 (mặc định) | 0,432 | 0,34-0,56 | **0,310** trần IP | 870 / 44 |
| `vpn_ip` | 0,05 (mặc định) | 0,257 | 0,17-0,38 | **0,257** | 387 / 52 |
| `blocklist_hit` | 0,05 (mặc định) | - (không có mẫu) | - | **0,05** + `min_action=lock` | 0 / 0 |

Mọi trọng số trong hồ sơ giờ có trường `source`: `rba` / `default` / `corpus_mr24` / `corpus_mr24_capped`.

### 3. Mức hành động tối thiểu, chốt bằng số đo (giữ cả năm mức)

| Luật | Mức | Lần thử hợp lệ bị chính luật ép (bộ đánh giá) | Quyết định |
|---|---|---|---|
| `credential_stuffing` | alert | 0 (kể cả 5-15 đồng nghiệp sau một NAT văn phòng) | giữ, chỉ phạm vi IP ép (phạm vi ASN báo nhầm 684/10.000 trên RBA, [`calibration.md#mo-rong-1`](calibration.md#mo-rong-1)) |
| `impossible_travel` | alert | 0 (kể cả đi công tác bằng máy bay) | giữ |
| `blocklist_hit` | lock | không đo được (không có mẫu), quyết định của quản trị viên | giữ |
| `success_after_failures` | step_up | 20 (1,5%), toàn bộ "quên mật khẩu" (sai 4-6 lần rồi đúng) | giữ: bỏ thì chỉ 27% biến thể "đoán trúng mật khẩu" còn bị luật chặn |
| `brute_force` | alert | 25 (1,85%), toàn bộ "quên mật khẩu" | giữ, xem dưới |

`brute_force`: đã thử bỏ mức ép (báo nhầm lớp luật 3,4% → 1,5%), nhưng 30% biến thể dò mật khẩu từ IP dân cư Việt Nam bằng
trình duyệt thường không còn được luật tự cảnh báo, và "nhập sai 5 lần" không ra cảnh báo nào, đúng thứ người xem demo sẽ thử.
Mức `alert` chỉ hiện cho quản trị, không cản người dùng. Số lần sai một mình không thể phân biệt "quên mật khẩu 5-6 lần"
với "dò mật khẩu ngắn 5-12 lần"; phân biệt cần thêm ngữ cảnh (máy/vị trí quen, kiểu "smart lockout"), để lại cho các giai đoạn sau.

### 4. Kết quả trên bộ đánh giá (1.321 lần thử hợp lệ, 450 biến thể tấn công)

| Chỉ số | Trước (hành động thật) | Sau hiệu chỉnh |
|---|---|---|
| Lần thử hợp lệ bị cảnh báo trở lên, chỉ luật | 3,4% | 3,4% (100% là họ "quên mật khẩu"; 9 họ hợp lệ còn lại: 0%) |
| … trong đó bị xác thực thêm/khoá, chỉ luật | 1,5% | 1,5% |
| Lần thử hợp lệ bị cảnh báo trở lên, mọi nguồn | 33,5% | 33,5% |
| … bị xác thực thêm/khoá, mọi nguồn | 4,5% | 6,0% (tăng) |
| Tỉ lệ phát hiện trung bình 15 họ tấn công, chỉ luật | 58,4% | 71,8% |
| Tỉ lệ phát hiện trung bình 15 họ tấn công, mọi nguồn | 89,3% | 95,1% |

Họ tấn công tăng: dò danh sách tài khoản 70% → 100%, bot/công cụ tự động 43% → 100% (mọi nguồn); chỉ luật: rải mật khẩu chậm
3% → 60%, đăng nhập qua Tor/VPN 0% → 23%. Còn thấp: tài khoản ngủ đông 37% (mọi nguồn).

Điều kiện hoàn thành (báo nhầm ≤ 1%) chưa đạt ở bước này:
- Lớp luật: 3,4%, toàn bộ là ca "quên mật khẩu" ở trên (cố ý: cảnh báo cho quản trị + OTP khi đăng nhập được).
- Mọi nguồn: 33,5%, gần như toàn bộ do `hybrid_cp2`; vấn đề này được giải quyết ở bước sau ([`calibration.md#do-lech-mien`](calibration.md#do-lech-mien):
  còn 19,3%, OTP/khoá 1,7%). Giá trị "AUC 0,23" ghi nhận ở lần chạy bộ kịch bản trước là nghịch lý Simpson, không phải mô hình ngược
  chiều (xem cùng tài liệu).
- Người dùng VPN hợp lệ bị xác thực thêm/khoá tăng 29 → 48/61 lần thử: trọng số datacenter (0,31) cộng lên nền 0,45-0,67 mà
  `hybrid_cp2` cho IP VPN. Một mình trọng số này không cảnh báo (họ `vpn_user` chỉ luật: 0%). Sau khi trừ độ lệch miền
  ([`calibration.md#do-lech-mien`](calibration.md#do-lech-mien)): 1/61.

Bộ 20 kịch bản (bộ chạy ở [`testing.md`](testing.md) mục 4): 3 kịch bản hợp lệ không đổi; 4 kịch bản trước đây lọt giờ bị bắt (dò danh sách tài khoản,
bot UA, Tor, nhảy nhiều quốc gia), nhịp đều như máy bị bắt từ bước 2 (trước: bước 5); datacenter/VPN một mình vẫn `allow` (đúng
trần); 8 kịch bản tấn công lên `lock` (hai bằng chứng mạnh cùng lúc); E2E TC1 giữ 1 cảnh báo `step_up`. Tổng cảnh báo 40 → 44.

### 5. Giới hạn

- Trọng số mới đo trên dữ liệu tự sinh: các họ tấn công/hợp lệ do nhóm thiết kế; LR phụ thuộc thành phần đó. Vì vậy có
  hai trần ở mục 1 và mọi trọng số ghi nguồn. Không có ca hợp lệ dùng Tor hay công cụ tự động trong bộ kịch bản có nhãn.
- Noisy-OR giữa các luật khác nhóm vẫn coi chúng độc lập (ví dụ `scripted_client` và `bot_user_agent` cùng đọc chuỗi UA), đo thử
  "max theo từng nhóm luật": báo nhầm không đổi, chỉ ít ca bị khoá hơn (lần thử độc hại bị khoá, chỉ luật: 28,9% → 23,8%); chưa
  đổi để giữ nguyên công thức và số đã công bố.

### 6. Lý do một số lựa chọn thiết kế

- Trọng số 0,57 của 10 luật không phải số đặt tay cho từng luật: số đo là cột "LR → w" (0,75-0,99, có khoảng tin cậy), còn 0,57 là trần
  chính sách suy ra từ ngưỡng `step_up` (58). Dữ liệu tự sinh chỉ đủ cho thấy luật mạnh, không đủ để một luật một mình khoá người dùng
  thật. Bỏ trần thì báo nhầm không đổi (không luật nào trong 10 luật đó khớp lần thử hợp lệ), chỉ có thêm ca tấn công bị khoá.
- Không dùng độ chính xác vì tỉ lệ tấn công trong bộ kịch bản có nhãn do nhóm chọn; LR không phụ thuộc tỉ lệ đó, sau đó được quy về tỉ lệ
  tấn công của RBA để cùng thang với 5 trọng số giữ lại.
- Nhập sai 5 lần bị cảnh báo: cảnh báo chỉ hiện cho quản trị viên, không cản người dùng; đăng nhập được sau ≥ 5 lần sai thì phải qua
  OTP. Phương án bỏ mức ép đã được đo, đánh đổi ở mục 3.
- VPN một mình không bị cảnh báo do trần nhóm IP (người dùng thật hay dùng VPN công ty); khi có tín hiệu khác thì đủ: họ "đăng nhập qua
  Tor/VPN" bị bắt 100% khi tính cả mô hình. Riêng Tor một mình đã đủ cảnh báo (0,57).
- Báo nhầm 33,5% (mọi nguồn) là số đo thật ở bước này; nguyên nhân là `hybrid_cp2` học trên RBA, gần như không có mạng Việt Nam. Sau bước
  hiệu chỉnh độ lệch miền, tỉ lệ còn 19,3%, phần lớn là cảnh báo (không cản) của mô hình địa lý-thời gian ở các họ khác thường nhưng hợp
  lệ.

<a id="do-lech-mien"></a>

## Phần 3. Hiệu chỉnh `hybrid_cp2` cho người dùng Việt Nam và theo dõi sức khoẻ mô hình
Trong phần này, "trước hiệu chỉnh" là trạng thái sau khi gộp cảnh báo theo sự cố, "sau hiệu chỉnh" là trạng thái sau đợt hiệu chỉnh gồm [`calibration.md#trong-so-luat`](calibration.md#trong-so-luat)
và tài liệu này. Trang Model Health nhắc tới bên dưới về sau đã được bỏ khỏi giao diện; số liệu tương ứng vẫn có qua API `GET /model-health`.

Mã: [`ml/corpus/calibrate_ml.py`](../backend/ml/corpus/calibrate_ml.py) (độ lệch miền), `MlDomainShift` trong
[`hybrid/calibration.py`](../backend/app/detection/hybrid/calibration.py), [`ml/rba/drift.py`](../backend/ml/rba/drift.py) +
[`routers/model_health.py`](../backend/app/routers/model_health.py) (sức khoẻ) · test:
[`test_ml_domain_shift.py`](../backend/tests/test_ml_domain_shift.py) và các test trong `test_hybrid_calibration.py`,
`test_hybrid_runtime.py`, `test_rba_drift.py`, `test_model_health_router.py`. Dữ liệu: bộ kịch bản có nhãn (tự sinh) chạy lại với
`--with-model-inputs` (ghi thêm điểm thô, xác suất đuôi từng thành phần, 50 đặc trưng) vào `ml/artifacts/corpus/mr26/`.

```
cd backend
venv\Scripts\python.exe -m ml.corpus.run --split both --with-model-inputs --out-dir ml/artifacts/corpus/mr26
venv\Scripts\python.exe -m ml.corpus.calibrate_ml --write
```

### 1. Chẩn đoán: mô hình không ngược chiều, mà là nghịch lý Simpson cộng lệch miền

Lần chạy đầu của bộ kịch bản có nhãn ghi nhận "AUC của `hybrid_cp2` là 0,23, ngược chiều trên lưu lượng Việt Nam". Phân tích lại
từng thành phần:

| Phạm vi | AUC trên bộ hiệu chỉnh |
|---|---|
| Mọi lần thử gộp chung | 0,24 |
| Chỉ lần đăng nhập thành công | 0,88 |
| Chỉ lần thất bại | 0,94 |
| Thành phần `ip_tan_cong` (chấm mọi lần thử) | 0,92 |
| Thành phần `chiem_tai_khoan` / `bat_thuong` (chỉ chấm lần thành công) | 0,96 / 0,86 |

Hai thành phần chỉ chấm lần thành công (đúng thiết kế chiếm tài khoản chỉ xảy ra khi đã qua mật khẩu). Lần thất bại, đa
số là tấn công: chỉ có 1/3 thành phần chấm nên điểm thấp; lần thành công, đa số hợp lệ, có cả 3 nên điểm cao. Gộp hai nhóm
lại thì thứ hạng đảo: nghịch lý Simpson.

Phần thật sự sai là lệch miền ở lần thành công: điểm thô là −log10 "xác suất đuôi" so với người dùng hợp lệ của RBA. Người
dùng hợp lệ Việt Nam cao hơn RBA một khoảng gần như không đổi ở mọi phân vị:

| Phân vị (lần thành công hợp lệ) | 50% | 90% | 95% | 99% | 99,5% |
|---|---|---|---|---|---|
| RBA (val, trọng số dân số) | 0,59 | 1,37 | 1,67 | 2,39 | 2,70 |
| Việt Nam (bộ hiệu chỉnh) | 2,25 | 2,97 | 3,60 | 4,17 | 4,35 |
| Chênh lệch | 1,65 | 1,61 | 1,93 | 1,78 | 1,66 |

Nguyên nhân: mạng/quốc gia Việt Nam cực hiếm trong RBA, và các đặc trưng độ hiếm toàn cục (`rare_*`, `llr_*`) tính theo số lượt
của chính hệ thống, nên một hệ thống nhỏ cho ra các giá trị mà mô hình chưa từng thấy. Lần thất bại hợp lệ thì không lệch lên (99%: 0,60 so với 2,24).

### 2. Cách sửa: độ lệch miền, không train lại

Δ_thành_công = Q_VN(99%) − Q_RBA(99%) = 4,168 − 2,391 = 1,78 (KTC 95% bootstrap theo biến thể: 1,61-1,97). Khi chấm điểm:
xác suất = đường hiệu chỉnh RBA áp lên (điểm thô − Δ). Phân vị 99% tương ứng 1 − FPR mục tiêu dùng để đặt ngưỡng `alert`.

- Chỉ dùng lưu lượng hợp lệ. Đã thử fit thẳng isotonic trên nhãn của bộ kịch bản có nhãn (tách thành công/thất bại, quy về tỉ lệ tấn
  công của RBA): mô hình học luôn thiết kế của bộ dữ liệu, lần thất bại có điểm ≥ 1 thành "chắc chắn tấn công" (vì 92% lần
  thất bại trong bộ là tấn công), và ATO trên RBA giảm từ 31,6% còn 0%. Phương án này bị loại.
- Δ cho lần thất bại = 0 (đo ra âm, chặn ở 0): không làm mô hình nhạy hơn bản đã đo trên RBA. `MlDomainShift` từ chối Δ < 0.
- Số đo trên RBA giữ nguyên theo cấu trúc: RBA là miền tham chiếu, Δ = 0; mô hình, đường hiệu chỉnh và ngưỡng không đổi. Kiểm lại trên
  RBA với hồ sơ đang dùng: với trọng số luật ban đầu ([`hybrid-risk-engine.md`](hybrid-risk-engine.md)) tái tạo đúng số đã công bố
  (≥ alert: `attack_ip/test` 43,4%, `ato/future` 36,8%, `ato/all` 29,2%; báo nhầm val 0,71%); với trọng số sau
  [`calibration.md#trong-so-luat`](calibration.md#trong-so-luat): 43,4% / 36,8% / 30,0%, báo nhầm 0,73%.
- Kiểm chéo trên log của cơ sở dữ liệu phát triển (không dùng để đo Δ): trung vị lần thành công của 300 lần thử gần nhất trừ trung vị
  RBA = 1,93 (230 lần thành công), nằm trong KTC của Δ đo trên bộ kịch bản có nhãn. Trang Model Health hiện số này.

### 3. Kết quả (bộ kịch bản có nhãn, 1.321 lần thử hợp lệ, 450 biến thể tấn công)

| Chỉ số | Trước hiệu chỉnh | Sau hiệu chỉnh |
|---|---|---|
| Hợp lệ bị cảnh báo, riêng `hybrid_cp2` | 24,0% | 0,15% |
| Hợp lệ bị cảnh báo, mọi nguồn | 33,5% | 19,3% |
| Hợp lệ bị xác thực thêm/khoá, mọi nguồn | 6,0% | 1,7% |
| Phát hiện trung bình 15 họ tấn công | 95,1% | 94,7% |

Theo họ hợp lệ (cảnh báo trở lên / xác thực thêm-khoá, trên số lần thử): theo thói quen 21 → 0/146; tài khoản mới 0/150;
gõ sai 34 → 6/84 (OTP 8 → 0); đổi wifi/4G 29 → 9/94; NAT văn phòng 123 → 40/390; đăng nhập đêm 28 → 21/65; đi công tác
60 → 42/93; thiết bị mới 32 → 31/56; quên mật khẩu 55 → 45/182 (OTP 23 → 20, luật `success_after_failures`, cố ý);
VPN 61 → 61/61 nhưng OTP/khoá 48 → 2. Tấn công: chỉ "proxy cùng nước" giảm 90% → 83%; còn lại giữ nguyên (ngủ đông vẫn 37%).

Nguồn của 255 lần báo nhầm còn lại: mô hình địa lý-thời gian `ml_geo` 205 (VPN 56, đi công tác 42, NAT văn phòng 40,
thiết bị mới 31, đêm 21…), `brute_force` 25 và `success_after_failures` 20 (quên mật khẩu, xem [`calibration.md#trong-so-luat`](calibration.md#trong-so-luat)), `hybrid_cp2` 2, datacenter 3.
`ml_geo` một mình chỉ tạo cảnh báo cho quản trị viên (trần 0,382), không cản người dùng: đó là các họ "khác thường nhưng hợp
lệ" mà bộ kịch bản có nhãn cố tình dồn vào (8/10 họ hợp lệ là ca khó).

Phương án đã đo nhưng không áp dụng (quyết định đưa ra ở đợt hiệu chỉnh này): hạ `ml_geo` một mình xuống dưới `alert` (trần 0,31). Báo nhầm giảm
19,3% → 7,9% nhưng phát hiện trung bình giảm 94,7% → 81,3%, "mô phỏng tinh vi" và "proxy cùng nước" từ 100%/83% xuống 0%
(`ml_geo` là tín hiệu duy nhất bắt hai kiểu chiếm tài khoản này).

Bộ 20 kịch bản ([`testing.md`](testing.md) mục 4): không kịch bản tấn công nào đổi bước phát hiện hay hành động; kịch bản hợp lệ "đăng
nhập theo thói quen" (trước đó bị `hybrid_cp2` báo nhầm) không còn bị báo; cảnh báo 44 → 43. Kịch bản đối chứng âm `benign_control`
([`alert-intelligence-v2.md`](alert-intelligence-v2.md)) không bị báo, xem mục 4.

### 4. `benign_control`, hai lỗi của chính kịch bản, sửa và ghi lại

1. `_seed_history` ghi lịch sử chỉ có IP/UA thô: thiếu GeoIP/ASN, dấu vân tay thiết bị và sổ sách thiết bị/vị trí quen/giờ quen
   (cùng thiếu sót đã ghi và đã sửa cho bộ chạy kịch bản, nhưng chưa sửa ở đây). Giờ ghi như một lần thành công thật.
2. Lịch sử "quen thuộc" là 10 lần đăng nhập trong 10 giờ liên tiếp (19h-4h giờ Việt Nam) rồi im 10 ngày, mô hình địa lý báo
   "khoảng cách lần trước ↑, lệch giờ ↑" là đúng với lịch sử đó. Giờ là mỗi ngày một lần cùng giờ, lần gần nhất hôm qua.

Sau hai lần sửa, kịch bản không bị báo. Với cùng kịch bản đã sửa, `hybrid_cp2` cho 0,29 khi không trừ Δ (sát ngưỡng 0,32, chỉ cần thêm
chút bằng chứng là thành cảnh báo, đúng hiện tượng đã gặp) và 0,006 khi có trừ Δ.

### 5. Sức khoẻ mô hình (`GET /model-health`)

- Độ trôi của chính hệ thống: 300 lần thử đầu của log thật so với 300 gần nhất (chưa đủ 600 thì chia đôi theo thời gian), cùng
  nguồn, cùng cách tính. Thêm PSI của điểm `hybrid_cp2` và tỉ lệ lần thử mà riêng mô hình đủ cảnh báo ở mỗi cửa sổ. Trên cơ sở
  dữ liệu phát triển: cửa sổ đầu 14-20/9, cửa sổ gần nhất là 300 lần thử dồn trong 30 phút ngày 28/9 (đợt chạy demo/kịch bản), nên PSI lớn
  là đúng.
- Khoảng cách RBA → hệ thống (bảng riêng, nhãn "khác xa/khác vừa/gần" chứ không gọi là "trôi"), kèm Δ đang dùng (KTC, nguồn)
  và Δ ước lượng lại từ log thật. Trước đây chỉ có số này nên mọi đặc trưng luôn "trôi đáng kể" và không đọc ra được thông tin gì.
- Thời gian tính khoảng 4,6 giây cho hai cửa sổ trên cơ sở dữ liệu phát triển (trước: khoảng 2 giây cho một cửa sổ), lưu đệm 10 phút như cũ.

### 6. So sánh trước và sau hiệu chỉnh

| Chỉ số | Trước hiệu chỉnh (đo trên bộ kịch bản có nhãn lần đầu) | Sau hiệu chỉnh |
|---|---|---|
| Hành vi vững / 25 (tín hiệu của chính nó đủ cảnh báo, đo trên 20 kịch bản) | 10 | 18 |
| Hợp lệ bị cảnh báo, bộ kịch bản có nhãn, mọi nguồn | 33,5% | 19,3% |
| Hợp lệ bị xác thực thêm/khoá, mọi nguồn | 4,5% | 1,7% |
| Phát hiện trung bình 15 họ tấn công | 89,3% | 94,7% |
| Độ trễ pipeline trong tiến trình, trung vị / p95 (DB tạm, 2 lượt) | 103-120 / 119-141 ms | 83-104 / 98-114 ms |

Tám hành vi mới thành vững nhờ trọng số dò danh sách tài khoản, bot UA, Tor, thử từ nhiều quốc gia, botnet phân tán, client
kịch bản, xoay UA, nhịp đều như máy. Còn phụ thuộc hoàn cảnh: rải mật khẩu chậm, nhiều quốc gia cùng lúc, proxy cùng nước. Không
cảnh báo: datacenter, VPN (cố ý, trần), đăng nhập dồn dập. Mơ hồ có chủ đích: mô phỏng tinh vi.

Báo nhầm theo từng luật (lần thử hợp lệ của bộ đánh giá mà luật khớp): `datacenter_ip` 44, `vpn_ip` 52 (một mình không cảnh
báo: trần), `brute_force` 25, `success_after_failures` 20, mọi luật khác 0. Theo nguồn của báo nhầm còn lại: `ml_geo` 205,
`brute_force` 25, `hybrid_cp2` 22 (trong đó 20 là lần thử mà `success_after_failures` đã ép OTP), datacenter 3.

Độ trễ đo bằng cùng script với lần đo trước hiệu chỉnh trên bản chép cơ sở dữ liệu phát triển (`lad_bench`, xoá sau khi đo), mỗi tình huống 30 lần × 2
lượt. Hệ thống không chậm hơn; phần nhanh hơn nằm trong dao động giữa các lượt và do dữ liệu khác (dữ liệu benchmark đã được dọn sau lần đo đó),
nên không quy cho đợt hiệu chỉnh này.

### 7. Giới hạn

- Δ đo trên dữ liệu tự sinh (họ hợp lệ do nhóm thiết kế, nhiều ca khó); kiểm chéo duy nhất là log của cơ sở dữ liệu phát triển (cũng là
  dữ liệu demo). Khi có log thật, đọc Δ ước lượng qua `GET /model-health`; nếu lệch khỏi KTC thì chạy lại `calibrate_ml`.
- Một Δ cho mọi phân vị là xấp xỉ: ở 99,9% chênh lệch chỉ 1,01 (bộ kịch bản có nhãn không có đủ ca cực hiếm hợp lệ để đo đuôi).
- Đặc trưng độ hiếm phụ thuộc quy mô dữ liệu: Δ đúng cho quy mô hiện tại; hệ thống lớn lên thì Δ giảm dần, theo dõi được
  qua `GET /model-health`.
- Bộ kịch bản có nhãn chạy mỗi biến thể trên DB gần như rỗng: các đặc trưng toàn cục ở đó còn cực đoan hơn hệ thống thật; Δ trên log phát triển
  (1,93) gần Δ trên bộ kịch bản có nhãn (1,78) cho thấy ảnh hưởng không lớn.

### 8. Lý do một số lựa chọn thiết kế

- Không huấn luyện lại mô hình trên dữ liệu Việt Nam vì không có dữ liệu Việt Nam thật có nhãn; huấn luyện trên dữ liệu tự sinh thì mô
  hình học theo thiết kế của nhóm (đã đo: fit trên nhãn làm mất toàn bộ ATO bắt được trên RBA). Độ lệch miền chỉ dùng lưu lượng hợp lệ,
  chỉ một tham số, có khoảng tin cậy và giữ nguyên mọi số đo trên RBA.
- Giá trị 1,78 là hiệu hai phân vị 99% đo được; mức 99% lấy từ FPR mục tiêu 1% của ngưỡng `alert`. KTC là 1,61-1,97; log của hệ thống cho
  1,93.
- Giá trị AUC 0,23 ở lần đo đầu là số đúng nhưng diễn giải sai: gộp lần thành công và lần thất bại gây nghịch lý Simpson (mục 1).
- 19,3% báo nhầm còn lại gần như toàn bộ là cảnh báo (không cản người dùng) của mô hình địa lý-thời gian ở các ca thật sự khác thường (VPN,
  đi công tác, thiết bị mới, đăng nhập đêm); ca đăng nhập theo thói quen là 0%. Tắt nguồn này thì mất khả năng bắt chiếm tài khoản tinh vi
  (đã đo: 100% → 0%).
- PSI trước đây luôn "trôi đáng kể" vì so hai nguồn khác hẳn nhau (RBA và hệ thống). Nay khoảng cách RBA → hệ thống được tách riêng, còn
  độ trôi là so hệ thống với chính nó theo thời gian.

<a id="mo-rong-1"></a>

## Phần 4. Mở rộng hành vi, đợt 1
Mã: [`ml/corpus/behaviors.py`](../backend/ml/corpus/behaviors.py) (đánh giá "hành vi vững"), luật trong
[`rules_auth.py`](../backend/app/detection/engine/rules_auth.py) / [`rules_automation.py`](../backend/app/detection/engine/rules_automation.py),
cổng "cùng phiên" trong [`pipeline.py`](../backend/app/detection/pipeline.py), họ dữ liệu mới trong
[`ml/corpus/families.py`](../backend/ml/corpus/families.py) · test: `test_rule_engine_rules.py`, `test_hybrid_combine.py`,
`test_pipeline_mr22.py`, `test_behaviors.py`, `test_calibration_corpus.py`. Dữ liệu: bộ kịch bản có nhãn (tự sinh, 29 họ, 870 biến
thể mỗi phần) chạy lại vào `ml/artifacts/corpus/mr27/`; RBA (dữ liệu tổng hợp) cho phép đo báo nhầm trên quy mô lớn.

```
cd backend
venv\Scripts\python.exe -m ml.corpus.run --split both --with-model-inputs --out-dir ml/artifacts/corpus/mr27
venv\Scripts\python.exe -m ml.corpus.behaviors --write
```

### 1. Định nghĩa "vững", đặt trước khi đo

Một hành vi được coi là vững khi kịch bản tấn công có cảnh báo nhờ chính tín hiệu của nó, và lưu lượng hợp lệ khó không vượt mục tiêu
báo nhầm. Cụ thể: chấm lại từng lần thử bằng `combine_risk` chỉ với tín hiệu riêng của hành vi (luật của nó, tôn trọng
shadow/enforce, hành động tối thiểu, cờ `forces`, hoặc nguồn mô hình), rồi:
- phát hiện nhờ chính tín hiệu ≥ 50% biến thể tấn công (bộ đánh giá có cả biến thể dưới ngưỡng, cố ý);
- báo nhầm của chính tín hiệu ≤ 1% lần thử của các họ hợp lệ.

### 2. Thay đổi

1. Phạm vi ASN không ép hành động tối thiểu (`Finding.forces` / `RuleHit.forces`). Đo trên RBA (val, lần khớp trên dòng bình
   thường / 10.000 đăng nhập hợp lệ thành công): `credential_stuffing` phạm vi IP 0,7, phạm vi ASN 684; `password_spray_slow`
   IP 24, ASN 532. Một nhà mạng gom hàng triệu người dùng thật (Viettel/VNPT ở Việt Nam). Phạm vi ASN vẫn là bằng chứng có trọng
   số, chỉ không tự ép `alert`. Trước đây, trên RBA, `credential_stuffing` ép cảnh báo ở ~6,8% dòng bình thường, số này không có
   trong báo cáo (đo trên xác suất gộp, chưa tính hành động tối thiểu).
2. `password_spray_slow`: thêm điều kiện tỉ lệ thành công của IP ≤ 0,2 (đặt trước khi đo, NAT văn phòng lớn có nhiều người gõ
   sai rải rác nhưng phần lớn lần thử thành công; IP rải mật khẩu gần như không bao giờ) và hành động tối thiểu `alert` ở phạm vi
   IP. Replay RBA (đến hết 08/2020): phạm vi IP từ 23,6 → 7,8/10.000 (train), 24,1 → 10,7 (val); độ chính xác train 21% → 39%.
3. Luật mới `success_burst` ("Đăng nhập thành công dồn dập", nhóm Tự động hoá, T1078): ≥ 8 lần thành công vào một tài khoản
   trong 10 phút (đặt trước khi đo). Thay cho kiểu `rapid_fire` của tầng 3 (bắt 0%). Trọng số đo bằng phương pháp tỉ số khả năng (LR) cho 0,72-0,97,
   giữ trần 0,57 (một mình chỉ cảnh báo). Chỉ mục mới `ok:u:<tài khoản>`.
4. Cổng "cùng phiên" của `ml_geo`: lần thử ≤ 30 phút sau một lần thành công cùng IP + cùng thiết bị thì mô hình địa lý-thời gian
   không chấm lại. Phát hiện khi đo: sau khi sửa lệch đặc trưng `minutes_since_last_login`, mô hình (học trên dữ liệu chỉ có
   khoảng cách ngắn ở nhãn bất thường `rapid_fire`) cảnh báo 53% lần chính chủ đăng nhập lại vài lần liền, cũng là điều người
   xem demo sẽ gặp khi đăng xuất rồi đăng nhập lại.
5. Bộ dữ liệu thêm 4 họ: `distributed_botnet_local` (5-10 IP dân cư Việt Nam, nhiều nhà mạng, chỉ bắt botnet nước ngoài
   nhờ khoảng cách địa lý), `login_burst` (5-20 lần thành công bằng thông tin đã đánh cắp, có biến thể dưới ngưỡng); hợp lệ khó:
   `relogin` (đăng nhập lại 2-8 lần liền, 8 lần ở ~10% biến thể), `office_nat_day` (15-25 nhân viên sau một NAT cả ngày, 60-90% gõ sai
   một lần: đúng dáng rải mật khẩu).

Ngưỡng là 8 chứ không phải 3-4 như nhãn `rapid_fire` cũ vì replay RBA cho thấy ≥ 3 lần thành công/10 phút khớp 352-449 lần trên 10.000
đăng nhập hợp lệ (3,5-4,5%), còn ≥ 8 lần chỉ khớp 6,5-12,7. Đăng nhập lại 3-4 lần là hành vi thường của người thật; độ chính xác ở mọi
ngưỡng xấp xỉ tỉ lệ nền (thời điểm RBA có thành phần ngẫu nhiên, không dùng RBA để đo trọng số luật này).

### 3. Kết quả trên bộ đánh giá (29 họ, 3.043 lần thử hợp lệ)

| Hành vi | Phát hiện nhờ chính tín hiệu | Mọi nguồn | Báo nhầm của chính tín hiệu | Vững |
|---|---|---|---|---|
| Dò mật khẩu một tài khoản | 100% | 100% | 0,82% (riêng "quên mật khẩu": 13,7%) | Có (lưu ý họ "quên mật khẩu") |
| Nhồi thông tin đăng nhập | 100% | 100% | 0% | Có |
| Rải mật khẩu chậm | 100% | 100% | 0% (kể cả NAT văn phòng cả ngày) | Có (mới) |
| Botnet phân tán (IP nước ngoài/ẩn danh) | 87% | 100% | 0% | Có |
| Botnet phân tán cùng khu vực (IP Việt Nam) | 83% | 100% | 0% | Có (mới đo) |
| Dò danh sách tài khoản | 100% | 100% | 0% | Có |
| Thành công sau chuỗi sai | 100% | 100% | 0,66% (riêng "quên mật khẩu": 11,0%) | Có (lưu ý họ "quên mật khẩu") |
| Xoay User-Agent | 100% | 100% | 0% | Có |
| Nhịp thử đều như máy | 67% | 100% | 0% | Có |
| Bot / client kịch bản | 100% | 100% | 0% | Có |
| Thử từ nhiều quốc gia | 100% | 100% | 0% | Có |
| Đăng nhập qua Tor | 100% (7 biến thể) | 100% | 0% | Có |
| Di chuyển bất khả thi | 93% | 100% | 0% | Có |
| Đăng nhập thành công dồn dập | 80% (đúng các biến thể ≥ 8 lần) | 100% | 0,03% ("đăng nhập lại": 0,8%) | Có (mới) |
| Đăng nhập qua VPN/datacenter | 0% (cố ý, trần) | 100% | 0% | Không |
| Tài khoản ngủ đông | 37% | 37% | 10,2% (`ml_geo`) | Không |
| Proxy cùng nước, nhà mạng lạ | 83% | 83% | 10,2% (`ml_geo`) | Không |
| Mô phỏng tinh vi | 100% | 100% | 10,2% (`ml_geo`) | Không (mơ hồ có chủ đích) |

14/18 hành vi đo được trên bộ dữ liệu là vững. Hai hành vi dò mật khẩu chỉ dưới 1% vì bộ hợp lệ có nhiều họ khác; với riêng họ
"quên mật khẩu" (sai 4-6 lần rồi đúng) thì 11-14%: đếm số lần sai không phân biệt được hai trường hợp. Ba hành vi dựa vào `ml_geo`
không vững theo định nghĩa này vì `ml_geo` một mình cảnh báo (không cản) ở các họ khác thường nhưng hợp lệ, giữ theo quyết định ở đợt hiệu chỉnh độ lệch miền ([`calibration.md#do-lech-mien`](calibration.md#do-lech-mien) mục 6).

Toàn hệ thống, trên đúng 25 họ của lần đo trước: hợp lệ bị cảnh báo 19,3%, OTP/khoá 1,67%, phát hiện trung bình 94,7%, không đổi.
Họ hợp lệ mới: "đăng nhập lại" 38/121 lần thử bị cảnh báo (trước cổng "cùng phiên": 64), cùng máy với lần ngay trước 0/57; 28 là
thiết bị chưa từng dùng (đúng mục đích `ml_geo`, như họ "thiết bị mới"); 10 là quay lại máy quen ngay sau khi vừa đăng nhập bằng máy
khác (cổng chỉ áp khi cùng máy, nên khoảng cách vài chục giây vẫn bị coi là lạ, giới hạn còn lại, mục 4). "NAT văn phòng cả ngày"
64/1.601 (`ml_geo`: lệch giờ quen, nhân viên đăng nhập rải trong 8 giờ). 29 họ gộp: 11,7% / 0,76%.

Bộ 20 kịch bản (bộ chạy ở [`testing.md`](testing.md) mục 4): không kịch bản nào đổi bước phát hiện hay hành động; "rải mật khẩu chậm" cảnh báo đủ 18/18 tài khoản
(trước 17); cảnh báo 43 → 44. Trên RBA, cảnh báo bị ép trên dòng bình thường từ ~685 xuống ~11 trên 10.000 (phạm vi IP của nhồi thông tin
0,7 + rải mật khẩu có điều kiện 10,7); `success_burst` một mình cảnh báo thêm ~6,5/10.000 (không ép, qua trọng số).

### 4. Giới hạn

- Họ dữ liệu mới do nhóm thiết kế; ngưỡng luật đặt trước khi đo nhưng các họ được dựng quanh ngưỡng (có biến thể dưới ngưỡng).
- `success_burst` không đo được trên RBA (thời điểm ngẫu nhiên); trọng số chỉ từ bộ tự sinh, bị trần 0,57.
- Kẻ tấn công rải mật khẩu từ chính một NAT có nhiều người dùng thật (tỉ lệ thành công cao) sẽ lọt điều kiện mới, đánh đổi có chủ đích.
- `ml_geo` vẫn chấm cả lần thử thất bại (học chỉ trên lần thành công), một phần báo nhầm ở "NAT văn phòng cả ngày" là lần gõ sai; chưa đổi.
- Gốc của báo nhầm "đăng nhập lại" là mô hình địa lý-thời gian học trên dữ liệu chỉ có khoảng cách ngắn ở nhãn bất thường; cổng
  "cùng phiên" chỉ chữa trường hợp cùng máy. Sửa tận gốc cần train lại mô hình với lưu lượng đăng nhập lại hợp lệ, không làm (giữ
  nguyên số đo đã công bố).

### 5. Lý do một số lựa chọn thiết kế

- Phạm vi ASN không tự cảnh báo vì một nhà mạng phục vụ hàng triệu người; trên RBA, phạm vi ASN báo nhầm gấp khoảng 1.000 lần phạm vi IP.
  Phạm vi ASN vẫn là bằng chứng, nên khi kèm tín hiệu khác vẫn dẫn tới cảnh báo.
- Các ngưỡng 0,2 (tỉ lệ thành công), 8 lần và 30 phút được đặt trước khi đo theo lập luận vận hành (NAT, thời gian một phiên); số đo sau
  đó trên RBA và trên bộ kịch bản có nhãn nằm ở mục 2-3, kèm số liệu theo từng mức ngưỡng.
- Kiểu `rapid_fire` của tầng 3 bị thay vì nhãn đó là 3-4 lần đăng nhập lại cùng máy, xảy ra ở 3,5-4,5% đăng nhập hợp lệ trên RBA. Đăng
  nhập dồn dập thật (≥ 8 lần/10 phút) có luật riêng và giải thích được.
- Cổng "cùng phiên" chỉ bỏ qua khi cùng IP và cùng thiết bị với lần thành công ngay trước, tức ngữ cảnh vừa được chấm; đổi IP hoặc thiết
  bị thì mô hình chấm lại, còn đăng nhập dồn dập do `success_burst` phát hiện.

<a id="mo-rong-2"></a>

## Phần 5. Mở rộng hành vi, đợt 2: đoán mã OTP, cố thử khi đang bị khoá, một IP vào nhiều tài khoản
Mã: [`app/detection/gate.py`](../backend/app/detection/gate.py) (cửa của `/login` và `/login/verify-otp`), ba luật cuối
[`rules_auth.py`](../backend/app/detection/engine/rules_auth.py), chỉ mục mới trong [`indexes.py`](../backend/app/detection/engine/indexes.py),
router [`auth.py`](../backend/app/routers/auth.py), bộ chạy [`ml/corpus/run.py`](../backend/ml/corpus/run.py) (cửa `/login`, bước OTP,
khoá dựng sẵn), [`ml/corpus/behaviors.py`](../backend/ml/corpus/behaviors.py) · test: `test_auth_mr28.py`, `test_rule_engine_rules.py`,
`test_calibration_corpus.py`, `test_behaviors_mr28.py`, `test_login_context.py`. Dữ liệu: bộ kịch bản có nhãn lần 2 (tự sinh, 36 họ,
1.080 biến thể mỗi phần) ở `ml/artifacts/corpus/mr28/` (cửa `setup`) và `mr28_full/` (cửa `full`).

```
cd backend
venv\Scripts\python.exe -m ml.corpus.run --split both --with-model-inputs --out-dir ml/artifacts/corpus/mr28
venv\Scripts\python.exe -m ml.corpus.run --split evaluation --with-model-inputs --gate full --out-dir ml/artifacts/corpus/mr28_full
venv\Scripts\python.exe -m ml.corpus.behaviors --write
```

### 1. Vấn đề: hai loại lần thử không ai nhìn thấy

- Lần thử vào tài khoản/IP đang bị khoá: `POST /login` trả 423 ngay, trước cả bước kiểm tra mật khẩu, chỉ ghi audit
  `reject_blocked_login`, không qua phát hiện. Kẻ tấn công cứ thử, hết 30 phút khoá lại được 5 lần thử mới như chưa có gì.
- Lần nhập sai mã OTP: `POST /login/verify-otp` chỉ tăng bộ đếm của từng mã (tối đa 5 lần/mã). Kẻ đã có mật khẩu chỉ cần đăng nhập
  lại để lấy mã mới rồi đoán tiếp: không giới hạn, không ai biết.

`app/detection/gate.py` ghi hai loại này (kèm audit `reject_blocked_login` / `verify_otp_failed`) vào chính bộ đếm cửa sổ thời gian mà
rule engine đọc (`blk:u`, `blk:ip`, `otpf:u`); luật chấm ở lần đăng nhập kế tiếp đi qua pipeline, giữ nguyên "một bộ luật", không
có đường phát hiện thứ hai. Lỗi bộ đếm (Redis) không bao giờ chặn đăng nhập.

### 2. Ba luật mới (ngưỡng đặt trước khi đo)

| Luật | Điều kiện | Hành động tối thiểu | Vì sao |
|---|---|---|---|
| `otp_guessing` | ≥ 10 lần sai mã OTP / 24 giờ (= hết lượt 2 mã) | lock | Người có mật khẩu đúng mà không có mã: mật khẩu đã lộ. Mỗi mã 5 lần đoán, sau 2 mã khoá 30 phút → đoán 6 chữ số thành bất khả thi; một mã hết lượt có thể là chính chủ đọc nhầm mã cũ. |
| `blocked_retry` | ≥ 10 lần bị từ chối vì khoá / 1 giờ (theo tên đăng nhập, không phân biệt hoa/thường; hoặc theo IP) | step_up | Chấm ở lần thử đầu tiên sau khi khoá hết hạn. Không khoá lại: chủ tài khoản có OTP qua được, kẻ chỉ có mật khẩu thì không; khoá lại sẽ cho kẻ tấn công cách giữ chủ tài khoản bị khoá mãi. |
| `multi_account_success` | Một IP vào được ≥ 5 tài khoản / 1 giờ, mỗi tài khoản đều từ IP và thiết bị lạ với nó (cả lần thử này) | - (bằng chứng) | Kẻ đã có danh sách mật khẩu đúng vào từng tài khoản. NAT văn phòng (IP quen) và wifi hội nghị (máy của mình) không tính. |

`AccountHistory` có thêm `known_ips` (IP từng đăng nhập thành công), dựng từ đúng nhóm thành công mà đã truy vấn, không thêm truy vấn.
Cả ba không đo được trên RBA (không có OTP, không có khoá; IP và UA của RBA là tổng hợp, 52% lần đăng nhập hợp lệ có UA mới).

### 3. Bộ dữ liệu: cửa `/login` và hai chế độ

Bộ chạy tái hiện cửa `/login` bằng chính các hàm của `gate.py`: bước `otp_fail` ghi như `verify-otp`; khoá dựng sẵn của kịch bản
(`Variant.locks`) chặn ở cửa. Thêm 7 họ: tấn công `otp_guessing` (1-4 lượt × 5 mã sai, rồi đăng nhập lại, giả định bị đòi OTP),
`locked_hammering` (5-40 lần thử trong lúc khoá, rồi thử tiếp sau khi hết khoá), `account_checker` (3-12 tài khoản từ một IP, một công
cụ); hợp lệ khó `otp_typo` (sai 1-5 mã, tối đa 7), `locked_owner` (chủ bị khoá nhầm thử lại 1-8 lần), `training_lab` (phòng máy đào tạo:
IP và máy đều lạ), `event_wifi` (wifi hội nghị, máy của mình).

Phát hiện về phương pháp: khi mọi khoá chặn ở cửa (như chạy thật), hệ thống thường đã khoá kẻ tấn công bằng tín hiệu khác trước khi
tín hiệu riêng của hành vi đủ số lần để chấm: botnet phân tán 30/30 biến thể, nhịp đều như máy 25/30, đăng nhập dồn dập 22/30 bị "chặn
sớm". Đo "tín hiệu riêng có bắt được không" phải ở chế độ cửa `setup` (chỉ khoá dựng sẵn chặn ở cửa; khoá do hệ thống tạo trong biến thể chỉ
là bằng chứng `blocklist_hit`, đúng ngữ nghĩa của các lần đo trước); số của cả hệ thống được báo thêm ở chế độ `full`.

### 4. Kết quả (bộ đánh giá, cửa `setup`)

| Hành vi | Phát hiện nhờ chính tín hiệu | Mọi nguồn | Báo nhầm của chính tín hiệu | Vững |
|---|---|---|---|---|
| Đoán mã OTP liên tục | 83% (biến thể 1 lượt là dưới ngưỡng) | 100% | 0% (gõ sai OTP: 0) | Có |
| Cố đăng nhập khi đang bị khoá | 83% (biến thể < 10 lần là dưới ngưỡng) | 100% | 0% (chủ bị khoá nhầm thử lại: 0) | Có |
| Một IP đăng nhập thành công vào nhiều tài khoản | 0% | 100% | 0% | Không |

Trọng số (phương pháp ở [`calibration.md#trong-so-luat`](calibration.md#trong-so-luat), đo trên bộ hiệu chỉnh): `otp_guessing`, `blocked_retry` LR cho
0,79-0,93, giữ trần 0,57; `multi_account_success` 0,056 (KTC 0,03-0,10), phòng máy đào tạo khớp gần như mọi lần (luật một mình không bao giờ cảnh báo, chỉ góp bằng chứng). Đây là giới
hạn thật: một IP vào nhiều tài khoản bằng IP và máy lạ thì phòng máy đào tạo và kẻ tấn công trông giống hệt, cần quản trị viên khai báo
mạng nội bộ tin cậy (chưa làm). Kẻ tấn công trong họ này vẫn bị bắt 100% nhờ tín hiệu khác (vị trí/thiết bị lạ, công cụ tự động...).

Tổng 16/21 hành vi đo được trên bộ dữ liệu là vững (đợt 1: 14/18). Các họ cũ không đổi: 25 họ, hợp lệ bị cảnh báo
19,3%, OTP/khoá 1,67%, phát hiện 94,7%; 29 họ, 11,7% / 0,76%. Họ hợp lệ mới: gõ sai OTP 1/34 lần thử bị cảnh báo, chủ bị khoá
nhầm 2/30; wifi hội nghị 261/306 và phòng máy 310/317, toàn bộ do `ml_geo` (vị trí mới, chỉ cảnh báo, không cản: OTP/khoá 0), giữ
theo quyết định ở đợt hiệu chỉnh độ lệch miền ([`calibration.md#do-lech-mien`](calibration.md#do-lech-mien) mục 6). 36 họ gộp: 25,0% / 0,62%.

Như khi chạy thật (cửa `full`): mọi họ tấn công trừ "ngủ đông" (37%) và "proxy cùng nước" (83%) bị bắt 100%; báo nhầm không đổi (cửa hầu
như không chặn người dùng hợp lệ). Bộ 20 kịch bản: không kịch bản nào đổi (cảnh báo 44 → 44).

### 5. Giới hạn

- `otp_guessing` giả định kẻ tấn công được đòi OTP. Trên hệ thống này, kẻ có mật khẩu đúng đăng nhập từ một thành phố khác ở Việt Nam
  thường chỉ bị cảnh báo (mô hình địa lý-thời gian một mình bị chặn trên ở 0,382), tức là vào được mà không cần OTP. Đó là đánh đổi có chủ
  ý (không làm phiền người đi công tác), không phải lỗi của luật này.
- `blocked_retry` khoá theo tên đăng nhập: kẻ tấn công có thể khiến chủ tài khoản phải OTP sau mỗi lần khoá hết hạn (không khoá được chủ).
- Bước OTP và khoá dựng sẵn do nhóm mô phỏng; ngưỡng đặt trước nhưng họ dữ liệu dựng quanh ngưỡng (có biến thể dưới ngưỡng).

### 6. Lý do một số lựa chọn thiết kế

- Đoán OTP: mỗi mã cho 5 lần nhập; hai mã hết lượt trong 24 giờ thì lần đăng nhập kế tiếp bị khoá 30 phút và quản trị viên được báo mật
  khẩu có thể đã lộ. Với khoảng 20 lần đoán mỗi giờ, đoán đúng mã 6 chữ số mất hàng năm.
- Thử khi đang bị khoá: mỗi lần bị từ chối được đếm; khi hết khoá, lần thử đầu tiên phải qua OTP. Hệ thống không khoá lại để kẻ tấn công
  không giữ được chủ tài khoản ở ngoài mãi.
- Luật "một IP vào nhiều tài khoản" không tự cảnh báo vì phòng máy đào tạo có biểu hiện giống hệt (trọng số đo được 0,056); luật được giữ
  làm bằng chứng yếu, giải thích được, thay vì cảnh báo sau mỗi buổi đào tạo. Kẻ tấn công trong họ này vẫn bị bắt nhờ tín hiệu khác.
- Đo hai chế độ cửa vì khi chạy thật, hệ thống thường đã khoá kẻ tấn công trước khi luật riêng đủ dữ kiện; điều đó tốt cho an ninh nhưng
  làm số đo "tín hiệu riêng" mất ý nghĩa. Mỗi chế độ trả lời một câu hỏi khác nhau nên cả hai đều được báo cáo.

<a id="luat-ket-hop"></a>

## Phần 6. Luật kết hợp: đo bốn tổ hợp, giữ một
Mã: luật `anonymizer_new_device` trong [`rules_reputation.py`](../backend/app/detection/engine/rules_reputation.py), kho IP `datacenter_vn`
trong [`ml/corpus/ip_pools.py`](../backend/ml/corpus/ip_pools.py), họ dữ liệu trong [`ml/corpus/families.py`](../backend/ml/corpus/families.py),
trần trọng số `CONTEXT_ONLY` trong [`ml/corpus/calibrate_rules.py`](../backend/ml/corpus/calibrate_rules.py) · test: `test_rule_engine_rules.py`,
`test_hybrid_combine.py`, `test_calibration_corpus.py`. Dữ liệu: bộ kịch bản có nhãn lần 3 (tự sinh, 39 họ, 1.170 biến thể mỗi phần) ở
`ml/artifacts/corpus/mr29/` (cửa `setup`) và `mr29_full/` (cửa `full`).

### 1. Vì sao cần luật kết hợp

VPN và datacenter một mình không cảnh báo (trần 0,31) vì người dùng thật hay dùng VPN công ty hoặc dịch vụ đám mây. Nhưng noisy-OR coi
các bằng chứng là độc lập, nên tương tác kiểu "VPN và thiết bị chưa từng dùng" (mạnh hơn hẳn tổng hai phần) không được biểu diễn. Kế hoạch
triển khai nêu bốn tổ hợp ứng viên; cả bốn được đo trước trên bộ hiệu chỉnh (dữ liệu thiết kế), số dưới đây là trên bộ đánh giá. Thêm 3 họ để đo công bằng
(như phòng máy đào tạo): tấn công `vn_vps_takeover`, kẻ có mật khẩu thuê VPS ở Việt Nam để "ở cùng nước" (kho IP mới `datacenter_vn`:
dải datacenter của danh sách threat_intel mà GeoLite đặt ở Việt Nam, 89 dải); hợp lệ khó `vpn_typo` (người dùng VPN gõ sai mật khẩu bằng máy
của mình) và `vpn_new_device` (người dùng VPN đổi điện thoại mới).

| Tổ hợp | Khớp lần thử độc hại | Khớp lần thử hợp lệ | Quyết định |
|---|---|---|---|
| Tor/VPN/datacenter + thiết bị lạ | 987 / 4.589 | 29 / 3.846 (0,75%), toàn bộ "đổi điện thoại mới" | Giữ |
| Tor/VPN/datacenter + quốc gia mới | 1.005 | 156 (4,06%), điểm thoát VPN đổi nước liên tục | Loại |
| Tor/VPN/datacenter + đăng nhập sai | 960 | 40 (1,04%), người dùng VPN gõ sai | Loại |
| Bot/script UA + đăng nhập sai | 1.056 | 0 | Loại, cả 1.056 lần đã bị bot/script UA một mình cảnh báo: không bắt thêm gì, chỉ đếm trùng một bằng chứng |

### 2. Luật `anonymizer_new_device`, hành động thay vì cộng điểm

IP thuộc Tor/VPN/datacenter và User-Agent chưa từng đăng nhập thành công vào tài khoản (đã có lịch sử). Cùng nhóm "Danh tiếng hạ tầng" nên
gộp bằng max với `tor_exit`/`vpn_ip`/`datacenter_ip` (cùng một IP). Hai quyết định, đều do số đo:

- Hành động tối thiểu `step_up`: chủ tài khoản (ví dụ người dùng VPN đổi điện thoại) qua được bằng OTP; kẻ chỉ có mật khẩu bị chặn, nếu
  đoán OTP thì `otp_guessing` khoá.
- Trọng số giữ ở mức của IP (trần 0,31) dù số đo LR cho 0,66-0,81, vì phần "thiết bị mới" đã nằm trong nhóm mô hình (`ml_geo`, `hybrid_cp2`).
  Bản đầu dùng trọng số đo được (trần chung 0,57) thì cộng với mô hình thành khoá 29/44 lần đăng nhập của người dùng VPN hợp lệ đổi điện
  thoại; hạ còn 0,45-0,50 vẫn khoá 11 lần. Với `step_up` và trọng số 0,31: 0 lần khoá, 29 lần OTP. Đây là cùng lý do tránh đếm trùng như
  khi gộp hai mô hình bằng max và gộp nhóm danh tiếng bằng max.

### 3. Kết quả

Theo hành vi (cửa `setup`): "Đăng nhập qua VPN/datacenter bằng thiết bị lạ" bị bắt 83% nhờ chính luật (phần còn lại: kẻ tấn công vô tình dùng đúng
trình duyệt của nạn nhân), báo nhầm 0,75%, đạt chuẩn vững; "Chiếm tài khoản qua VPS trong nước" 97%, đạt chuẩn vững. VPN/datacenter một mình vẫn
không cảnh báo (cố ý). Tổng 18/23 hành vi đo được trên bộ dữ liệu đạt chuẩn vững (đợt trước: 16/21).

Chỉ dùng luật (khi mô hình không chạy, tức hồ sơ dự phòng, hoặc để giải thích): đăng nhập qua VPN/datacenter từ 0/23 lên 19/23 biến thể
bị bắt, VPS trong nước từ 0/30 lên 29/30; tất cả đều phải xác thực thêm; báo nhầm của lớp luật 1,20% → 1,95%, OTP/khoá 0,52% → 1,27% (đúng 29 lần OTP
của người dùng VPN đổi điện thoại).

Toàn hệ thống: VPS trong nước 61/64 lần thử phải OTP, 3 cảnh báo; người dùng VPN đổi điện thoại 29 OTP và 15 cảnh báo, 0 khoá. Các họ cũ
không đổi: 25 họ 19,30% / 1,67% / 94,7%; 29 họ 11,73% / 0,76%; 36 họ 24,96% / 0,62%. 39 họ: 27,1% / 1,35%.
Bộ 20 kịch bản: đổi đúng một, "tài khoản ngủ đông đăng nhập lại" (từ IP datacenter bằng thiết bị lạ) từ cảnh báo lên xác thực thêm;
cảnh báo 44 → 44.

### 4. Giới hạn

- Kẻ tấn công chép đúng User-Agent của nạn nhân thì né được (như mọi kiểm tra "thiết bị" dựa trên UA).
- Danh sách VPN/datacenter là bản chụp cộng đồng, không đầy đủ; dải VPS trong nước chỉ có 89 dải trong danh sách.
- Người dùng VPN đổi điện thoại phải OTP ở lần đầu: đánh đổi có chủ đích (không khoá).
- Noisy-OR giữa các nhóm vẫn coi chúng độc lập; chỉ xử lý đúng trường hợp đo được là đếm trùng.

### 5. Lý do một số lựa chọn thiết kế

- Chỉ giữ một luật kết hợp vì trong bốn tổ hợp đã đo, hai tổ hợp báo nhầm người dùng VPN thật (đổi nước, gõ sai) và một tổ hợp không bắt
  thêm được lần thử nào; thêm luật không có tác dụng chỉ làm hệ thống khó giải thích hơn.
- Trọng số dùng 0,31 thay vì 0,66-0,81 đo được vì phần vượt mức IP ("thiết bị mới") đã được mô hình tính; cộng thêm là đếm trùng, và hậu
  quả đo được là khoá người dùng thật. Hành động của luật đến từ mức tối thiểu "xác thực thêm" chứ không từ điểm.
- Kẻ tấn công dùng VPS trong nước là trường hợp luật này nhắm tới: 97% bị bắt nhờ chính luật, 61/64 lần thử phải OTP.
- Người dùng VPN chỉ bị yêu cầu OTP một lần khi đăng nhập qua VPN bằng thiết bị chưa từng dùng; dùng máy quen qua VPN thì không bị ảnh
  hưởng.
