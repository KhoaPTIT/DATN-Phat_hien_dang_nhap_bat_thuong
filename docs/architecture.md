# Kiến trúc hệ thống

Tài liệu mô tả hệ thống ở phiên bản hiện hành: các thành phần, đường đi của một lần đăng nhập, hai mô hình học máy, cách gộp điểm rủi
ro thành hành động, các số đo chính và giới hạn đã biết. Quá trình đi tới thiết kế này và số đo ở từng giai đoạn được ghi trong các báo
cáo thực nghiệm liệt kê ở [`README.md`](README.md).

## 1. Thành phần

```mermaid
flowchart LR
    U[Người dùng web app mẫu<br/>/login] -->|POST /login| API
    A[Quản trị viên<br/>dashboard] -->|JWT: REST + WebSocket| API
    subgraph Backend [Backend FastAPI]
        API[Routers] --> GATE[Cổng /login<br/>khoá, bộ đếm]
        GATE --> PIPE[Pipeline phát hiện<br/>5 bước]
        PIPE --> RULES[Rule engine<br/>24 luật]
        PIPE --> ML[2 mô hình học máy<br/>hybrid_cp2 + ml_geo]
        PIPE --> COMB[Gộp điểm<br/>noisy-OR + hành động tối thiểu]
        COMB --> ACT[Cảnh báo, OTP/khoá,<br/>chiến dịch]
        API --> GUARD[Bảo vệ cổng quản trị]
    end
    RULES <--> R[(Redis<br/>bộ đếm cửa sổ trượt)]
    PIPE <--> PG[(PostgreSQL<br/>log, cảnh báo, hồ sơ)]
    PIPE --> GEO[GeoLite2 + danh sách<br/>Tor/VPN/datacenter]
    ML --> ART[Tệp mô hình<br/>ml/artifacts]
    ACT -->|WebSocket| A
```

| Thành phần | Mã | Vai trò |
|---|---|---|
| Frontend | `frontend/src/` (React + Vite) | Web app mẫu `/login` (đối tượng được giám sát, có bước OTP); khu quản trị gồm dashboard thời gian thực (bản đồ, biểu đồ điểm, log, cảnh báo, khoá, nhật ký đăng nhập quản trị), Chiến dịch, Luật, Hồ sơ tài khoản |
| Trang đăng nhập công khai | `public-web/`, `backend/public_gateway/` | Trang đăng nhập triển khai trên Cloudflare Pages, gọi backend qua Cloudflare Tunnel và proxy chỉ cho phép các API đăng nhập ([`security-review.md`](security-review.md) mục 2) |
| Routers | `backend/app/routers/` | 21 endpoint (20 HTTP, 1 WebSocket), [`api-contract.md`](api-contract.md) |
| Cổng `/login` | `app/routers/auth.py`, `app/detection/gate.py` | Từ chối ngay tài khoản/IP đang bị khoá (trước cả bước kiểm tra mật khẩu); chạy bcrypt cả với tên không tồn tại; ghi lần bị từ chối và lần sai OTP vào bộ đếm của luật |
| Pipeline | `app/detection/pipeline.py` | 5 bước cho mỗi lần thử (mục 2) |
| Rule engine | `app/detection/engine/` | 24 luật trong 4 nhóm, cửa sổ thời gian trên Redis; bật/tắt và chỉnh ngưỡng khi hệ thống đang chạy, [`rule-catalog.md`](rule-catalog.md) (sinh tự động từ mã) |
| Mô hình | `app/detection/hybrid_runtime.py`, `ml_model.py` | `hybrid_cp2` và mô hình địa lý-thời gian (mục 3) |
| Gộp điểm | `app/detection/hybrid/` | Một điểm 0-100 và một hành động (mục 4) |
| Sau chấm điểm | `alert_intelligence.py`, `response_execution.py`, `campaign_correlation.py`, `adaptive_threshold.py` | Một sự cố = một cảnh báo; OTP/khoá tạm; gom chiến dịch theo IP/ASN; ngưỡng riêng từng tài khoản học từ phản hồi |
| Bảo vệ cổng quản trị | `app/admin_guard.py` | Giới hạn theo IP và theo tài khoản (khoá thông minh tách IP quen/lạ), ghi vết, [`security-review.md`](security-review.md) |
| Dữ liệu | PostgreSQL (15 bảng, [`db-schema.md`](db-schema.md)), Redis (bộ đếm luật), GeoLite2, `backend/threat_intel/` | |
| Ngoại tuyến | `backend/ml/rba/`, `ml/corpus/`, `ml/lanl/` | Huấn luyện và hiệu chỉnh trên RBA; bộ kịch bản có nhãn 39 họ để hiệu chỉnh và đo; kiểm chứng trên log thật LANL |

### Khoá Redis của rule engine

Tên khoá do `app/detection/engine/indexes.py` quản lý, có dạng `<loại>:<đối tượng>:<giá trị>`. Loại `log` đếm số lần, loại `set` đếm số
giá trị khác nhau (lưu lần thấy cuối).

| Khoá | Loại | Nội dung |
|---|---|---|
| `fail:u`, `fail:ip`, `fail:asn` | log | Lần thất bại theo tên đăng nhập / IP / ASN |
| `fi:u` | set | IP đã thất bại vào một tên đăng nhập |
| `fu:ip`, `fu:asn` | set | Tên đăng nhập đã thất bại từ một IP / ASN |
| `fua:ip` | set | User-Agent (đã băm) đã thất bại từ một IP |
| `nx:ip` | set | Tên không tồn tại đã thử từ một IP |
| `ok:u`, `ok:ip`, `ok:asn` | log | Lần thành công theo tài khoản / IP / ASN |
| `nn:ip` | set | Tài khoản đăng nhập thành công từ IP mà cả IP lẫn thiết bị đều lạ với tài khoản đó |
| `ctx:u` | set | Cặp `quốc gia\|ip` của các lần thành công |
| `cc:u` | set | Quốc gia của mọi lần thử vào một tên đăng nhập |
| `otpf:u` | log | Lần nhập sai OTP (ghi từ `POST /login/verify-otp`) |
| `blk:u`, `blk:ip` | log | Lần thử bị từ chối vì đang bị khoá (ghi từ `POST /login`) |

Mọi khoá được giữ 24 giờ, riêng `cc:u` giữ 7 ngày; tham số cửa sổ của luật bị giới hạn trong hai mức này. Thời gian luôn lấy theo thời
điểm của sự kiện, nên chạy lại (replay) log cũ cho cùng kết quả như lúc ghi.

## 2. Một lần đăng nhập đi qua hệ thống

```mermaid
sequenceDiagram
    participant B as Trình duyệt / script
    participant L as POST /login
    participant P as Pipeline
    participant D as Dashboard
    B->>L: tên, mật khẩu (+ IP, User-Agent)
    L->>L: tài khoản/IP đang khoá? → 423 ngay
    L->>L: bcrypt (cả khi tên không tồn tại)
    alt mật khẩu sai
        L-->>B: 401 (pipeline chạy nền)
    else mật khẩu đúng
        L->>P: chờ kết quả chấm điểm
        P->>P: 1 ghi lần thử + ngữ cảnh (lịch sử tài khoản, IP, ASN, GeoIP)
        P->>P: 2 luật → 3 hai mô hình → 4 gộp điểm
        P->>P: 5 cảnh báo / OTP / khoá / chiến dịch
        P-->>D: cảnh báo qua WebSocket
        P-->>L: hành động
        L-->>B: 200 thành công · 200 + OTP · 423 khoá
    end
```

Pipeline (`pipeline.py`) gồm năm bước. Mỗi bước cô lập lỗi bằng SAVEPOINT (`db.begin_nested()`), nên một bước hỏng không làm mất lần thử
đã ghi và không để lại trạng thái nửa vời kiểu "có điểm mà không có cảnh báo".

1. Ghi lần thử và dựng ngữ cảnh một lần (`login_context.py`): lịch sử tài khoản, thống kê IP/ASN trong 24 giờ, GeoIP, ASN, phân tích
   User-Agent. Luật, đặc trưng của mô hình và phần giải thích dùng chung ngữ cảnh này.
2. Luật: mọi luật đang bật chấm lần thử; luật khớp là một bằng chứng có trọng số.
3. Mô hình: `hybrid_cp2` chấm mọi lần thử; mô hình địa lý-thời gian chỉ chấm tài khoản đã có ít nhất 5 lần đăng nhập thành công (cổng
   cold-start) và bỏ qua lần đăng nhập lại cùng IP và thiết bị trong vòng 30 phút (cùng phiên).
4. Gộp điểm (mục 4) theo ngưỡng của nhóm hoặc ngưỡng riêng của tài khoản (học từ phản hồi "Đúng/Báo nhầm").
5. Hành động: mọi hành động khác "cho qua" tạo hoặc cập nhật cảnh báo của sự cố, kèm họ tấn công gợi ý, độ ưu tiên và danh sách bằng
   chứng; `step_up` gửi mã OTP; `lock` khoá tạm 30 phút (mật khẩu đúng thì khoá tài khoản, mật khẩu sai thì chặn IP nguồn, xem mục 4);
   nhiều tài khoản bị nhắm từ cùng hạ tầng được gom thành chiến dịch. Lần đăng nhập thành công cập nhật hồ sơ tài khoản (giờ quen,
   thiết bị và vị trí quen) sau khi chấm, vì đặc trưng của mô hình địa lý-thời gian phải thấy hồ sơ trước lần đăng nhập này.

### Sự cố, cảnh báo và chiến dịch

Sự cố là chuỗi lần thử bị đánh giá khác `allow` của cùng một tài khoản (hoặc cùng một IP khi tên đăng nhập không tồn tại), mỗi lần cách
lần trước không quá 15 phút (`alert_intelligence.DEDUP_WINDOW`). Cửa sổ trượt theo lần thử gần nhất và không phụ thuộc họ tấn công, nên
một cuộc tấn công đổi kiểu giữa chừng vẫn chỉ là một cảnh báo.

- Điểm và hành động của cảnh báo là điểm cao nhất và hành động nặng nhất của sự cố; bằng chứng là hợp của mọi lần thử (mỗi nguồn giữ
  trọng số lớn nhất) kèm chi tiết từng luật đã khớp.
- Họ tấn công và `rule_id` lấy theo lần thử quyết định (điểm cao nhất), ưu tiên luật đã ép hành động.
- Trạng thái sự cố nằm trong chính hàng `alerts` (cột `explanation`), không cần bảng riêng. Phần bằng chứng lưu cả hai đầu đường bay của
  di chuyển bất khả thi, nên bản đồ vẽ lại được sau khi tải lại trang.
- Phản ứng tự động chỉ được ghi khi sự cố mới hoặc hành động vừa tăng. Response HTTP của mỗi lần thử theo hành động của chính lần thử đó,
  nên lần thử đúng mật khẩu có hành động `step_up` luôn bị yêu cầu OTP.
- Tấn công nhiều tài khoản từ cùng hạ tầng tạo một cảnh báo cho mỗi tài khoản (OTP/khoá theo từng tài khoản) và được gom thành chiến dịch.

## 3. Hai mô hình học máy

| | `hybrid_cp2` | Mô hình địa lý-thời gian (`ml_geo`) |
|---|---|---|
| Loại | Tổ hợp 2 LightGBM và 1 Isolation Forest: điểm = −log10 của xác suất đuôi nhỏ nhất trong ba bộ (độ hiếm so với đăng nhập hợp lệ) | Isolation Forest |
| Dữ liệu học | Bộ RBA (học thuật, dữ liệu tổng hợp, 2,7 triệu dòng) | Dữ liệu tự sinh 40 tài khoản, 7 kiểu bất thường |
| Đặc trưng | 50: độ mới lạ so với tài khoản, nhịp/tần suất, hoạt động IP/ASN ([`rba-features.md`](rba-features.md)) | 9: giờ, thứ, độ lệch so với giờ quen, vị trí/thiết bị mới, khoảng cách từ nhà, tần suất |
| Ra xác suất | Hiệu chỉnh đơn điệu (isotonic) trên RBA, trừ trước độ lệch miền Δ = 1,78 cho lần đăng nhập thành công (người dùng Việt Nam khác RBA, [`calibration.md#do-lech-mien`](calibration.md#do-lech-mien)) | Hàm logistic theo khoảng cách tới ngưỡng của mô hình, chặn trên 0,382 |
| Một mình đạt tới | Không có trần: xác suất cao (≥ 0,58 / ≥ 0,70) tự đủ OTP / khoá | Tối đa "cảnh báo" |
| Tệp | `ml/artifacts/rba/hybrid_cp2.joblib` | `ml/artifacts/isolation_forest.joblib`, `scaler.joblib`, `meta.json` |
| Thẻ mô hình | [`model-card-rba.md`](model-card-rba.md) | [`ml-geo-model.md#kieu-bat-thuong-bo-sung`](ml-geo-model.md#kieu-bat-thuong-bo-sung), [`ml-geo-model.md#nguon-ml-geo`](ml-geo-model.md#nguon-ml-geo) |

Nếu thiếu tệp mô hình hoặc mã đặc trưng đã đổi so với lúc huấn luyện (`feature_signature` khác), hệ thống chạy tiếp bằng hồ sơ dự phòng
chỉ dùng luật (ngưỡng 40/65/85) và ghi log; `scripts/demo.py check` báo lỗi cho trường hợp này.

## 4. Gộp điểm và hành động

```
P(nhóm luật)       = noisy-OR( trọng số của từng luật đã khớp )                      # luật coi là bằng chứng độc lập
P(nhóm danh tiếng) = MAX( Tor, VPN, datacenter, blocklist, VPN/datacenter + thiết bị lạ )  # cùng một IP, không độc lập
P(nhóm ML)         = MAX( hybrid_cp2, ml_geo )                                          # hai mô hình thấy cùng tín hiệu
P                  = noisy-OR( P(luật), P(danh tiếng), P(ML) );   điểm = round(100 · P)

điểm < 32: cho qua · 32-57: cảnh báo · 58-69: xác thực thêm (OTP) · ≥ 70: khoá tạm
```

Ba ngưỡng là mức rủi ro, do `ml/rba/hybrid_calibrate.py` sinh tự động trên đăng nhập hợp lệ của RBA cho tỉ lệ báo nhầm 1% / 0,1% /
0,01% ([`hybrid-risk-engine.md`](hybrid-risk-engine.md)). Khi chạy thật, pipeline áp thêm chính sách phản ứng theo kết quả kiểm tra
mật khẩu (`password_ok` trong `hybrid/combine.py`), nên ngưỡng có hiệu lực là:

| Lần thử | Cho qua | Cảnh báo | Xác thực thêm (OTP) | Khoá |
|---|---|---|---|---|
| Mật khẩu đúng | < 32 | 32-57 | từ 58 | chỉ khi có bằng chứng mạnh: đoán OTP liên tục, nguồn trong danh sách chặn, Tor (≥ 70) |
| Mật khẩu sai | < 32 | 32-57 | không áp dụng (không có OTP để hỏi) | từ 58 |

- Mật khẩu đúng, điểm ≥ 70 nhưng không có bằng chứng mạnh: hạ xuống OTP, điểm hiển thị 69. Người nhập đúng mật khẩu có thể chính là chủ
  tài khoản (gõ sai vài lần rồi nhớ ra, hoặc vừa bị khoá nhầm); OTP vẫn chặn được kẻ chỉ có mật khẩu.
- Mật khẩu sai, điểm 58-69: nâng lên khoá, điểm hiển thị 70.
- Đối tượng bị khoá: mật khẩu đúng thì khoá tài khoản (người thử đã có mật khẩu, đổi IP là vào được). Mật khẩu sai thì chặn IP nguồn và
  không khoá tài khoản đang bị thử; nếu khoá tài khoản, chỉ cần gửi vài request sai bằng script là khoá được tài khoản của bất kỳ ai trong
  30 phút, còn kẻ tấn công vẫn tự do. Hai ngoại lệ vẫn khoá tài khoản: dò mật khẩu phân tán (mỗi IP chỉ vài lần nên chặn IP vô ích) và
  đoán OTP liên tục. Với tên đăng nhập không tồn tại, hệ thống chặn IP.
- Các phép đo ngoại tuyến (`ml/`) không truyền cờ mật khẩu nên vẫn đo mức rủi ro thuần.

Các thành phần của điểm:

- Trọng số luật là xác suất tấn công khi luật khớp, đo trên RBA hoặc trên bộ kịch bản có nhãn, kèm khoảng tin cậy và nguồn trong
  `app/detection/hybrid/profiles/rba_calibrated.json`. Có hai trần chính sách: luật đo trên bộ kịch bản tự dựng ≤ 0,57 (một mình chỉ đủ
  cảnh báo); VPN/datacenter ≤ 0,31 (một mình không cảnh báo vì có quá nhiều người dùng thật dùng VPN).
- Hành động tối thiểu: 9 luật xác định ép mức thấp nhất khi khớp ở chế độ bật. `blocklist_hit`, `otp_guessing` ép khoá;
  `success_after_failures`, `blocked_retry`, `anonymizer_new_device` ép OTP; `brute_force`, `credential_stuffing`, `password_spray_slow`,
  `impossible_travel` ép cảnh báo. Điểm hiển thị được nâng lên ngưỡng của hành động bị ép để điểm và hành động không mâu thuẫn.
- Chế độ luật: 19 luật "bật", 5 luật "theo dõi" (`datacenter_ip`, `vpn_ip`, `country_hop`, `rare_network_login`, `regular_rhythm`). Luật
  theo dõi vẫn là bằng chứng có trọng số nhưng không được ép hành động.
- Phân vai giữa luật và mô hình: luật xử lý các kiểu tấn công đã biết và ép hành động cho trường hợp chắc chắn; mô hình xử lý trường hợp
  "lạ so với thói quen" mà không luật nào thấy (kẻ giả mạo tinh vi, proxy cùng nước). `ml_geo` một mình tối đa cảnh báo; `hybrid_cp2` một
  mình đủ yêu cầu OTP khi xác suất của nó vượt ngưỡng (khoá thì theo chính sách ở trên). Trên bộ kịch bản có nhãn, riêng `hybrid_cp2` làm
  0,15% lần đăng nhập hợp lệ bị cảnh báo ([`calibration.md#do-lech-mien`](calibration.md#do-lech-mien)).

## 5. Số đo chính

| Hạng mục | Kết quả | Nguồn |
|---|---|---|
| Hành vi đo được trên bộ kịch bản 39 họ | 21/23 bị bắt (mọi nguồn); 18/23 "vững" theo tín hiệu riêng | [`behavior-coverage-matrix.md`](behavior-coverage-matrix.md) |
| Người dùng hợp lệ (3.846 lần thử, gồm ca khó) | 27,1% bị cảnh báo (chỉ quản trị viên thấy), 1,35% bị yêu cầu OTP hoặc khoá | [`calibration.md#luat-ket-hop`](calibration.md#luat-ket-hop) |
| Log thật LANL (tấn công thật của red team) | AUC theo user-ngày 0,873; xem 200 người/ngày bắt được 12,6% | [`lanl-validation.md`](lanl-validation.md) |
| Độ trễ `/login` | Trung vị 311 ms (bcrypt khoảng 210 ms), 10 request đồng thời p95 791 ms; soak 60 phút 0 lỗi | [`testing.md`](testing.md) |
| Kiểm thử tự động | 900/900 test qua ở đợt nghiệm thu (bộ test sau đó tăng lên 933), phủ mã `app/` 96-98% | [`testing.md`](testing.md) |

## 6. Giới hạn đã biết

- Bộ kịch bản 39 họ do nhóm tự dựng; bằng chứng trên tấn công thật chỉ có log LANL (log mạng nội bộ, khác đăng nhập web).
- Tài khoản ngủ đông chỉ bắt được 36,7%; với tài khoản chưa có lịch sử, mô hình gần như không phát hiện được (trên RBA: 0% chiếm tài
  khoản không có lịch sử).
- 27% lần đăng nhập hợp lệ khó vẫn bị cảnh báo cho quản trị viên.
- Backend chạy một tiến trình; WebSocket chỉ phát trong tiến trình đó (nhiều worker cần pub/sub).
- Hai lần thử đồng thời của cùng một sự cố mới có thể cùng không thấy sự cố đang mở và tạo hai cảnh báo (không khoá hàng). Cửa sổ 15 phút
  của sự cố là hằng số tự chọn, chưa đối chiếu với dữ liệu tấn công thật.
- Chưa có tác vụ xoá dữ liệu cá nhân theo thời hạn ([`security-review.md`](security-review.md) mục 4).
