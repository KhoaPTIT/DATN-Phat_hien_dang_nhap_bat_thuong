# Đánh giá mô hình học máy trên bộ RBA

> Báo cáo thực nghiệm theo giai đoạn: thiết kế và số đo được ghi tại thời điểm thực hiện, hệ thống đã thay đổi sau đó. Mô tả hệ thống
> hiện hành: [`architecture.md`](architecture.md).

Tài liệu gộp toàn bộ phần đánh giá học máy trên bộ dữ liệu RBA (dữ liệu tổng hợp, [`rba-data-card.md`](rba-data-card.md)): khung đánh giá, kết quả 13 mô hình, bảng đầy đủ kèm khoảng tin cậy, kiểm chứng kiểu tấn công mới và ablation, giải thích cảnh báo, chốt mô hình `hybrid_cp2` và so sánh với công cụ thương mại. Thẻ mô hình tóm tắt: [`model-card-rba.md`](model-card-rba.md).

Các phần:

1. [Khung đánh giá trên bộ RBA](#khung-danh-gia)
2. [Đánh giá mô hình học máy trên bộ RBA](#ket-qua)
3. [So sánh mô hình trên bộ RBA: bảng đầy đủ](#bang-day-du)
4. [Kiểm chứng "kiểu tấn công mới", ablation và phân tích lỗi](#kieu-tan-cong-moi)
5. [Giải thích cảnh báo](#giai-thich)
6. [Chốt mô hình `hybrid_cp2`](#chot-mo-hinh)
7. [So với công cụ thương mại và baseline học thuật](#so-sanh)

<a id="khung-danh-gia"></a>

## Phần 1. Khung đánh giá trên bộ RBA
Một lệnh sinh bảng kết quả chuẩn cho mọi mô hình hoặc luật chấm điểm, để so sánh công bằng giữa các phương pháp:

```bash
cd backend
venv\Scripts\python.exe -m ml.rba.report freeman_all            # tên đăng ký trong ml/rba/scorers.py
venv\Scripts\python.exe -m ml.rba.report all --n-boot 300      # so sánh mọi mô hình cạnh nhau
venv\Scripts\python.exe -m ml.rba.report random --n-boot 200
```

Kết quả in ra màn hình và lưu ở `backend/ml/artifacts/rba_reports/<tên>.md` và `.json`. Mã: [`metrics.py`](../backend/ml/rba/metrics.py) (chỉ số + bootstrap), [`eval_tasks.py`](../backend/ml/rba/eval_tasks.py) (các bài kiểm tra + bảng), [`attackers.py`](../backend/ml/rba/attackers.py) (mô phỏng kẻ tấn công), [`scorers.py`](../backend/ml/rba/scorers.py) (sổ đăng ký mô hình).

### 1. Nguyên tắc

- Cùng một bộ bài cho mọi mô hình. Mô hình chỉ là hàm `bảng đặc trưng → điểm rủi ro` (càng cao càng đáng ngờ).
- Có trọng số. Dòng tấn công chỉ được giữ theo nhóm IP nên cần trọng số `weight` để phục hồi tỉ lệ tấn công tự nhiên (~5,9%); nếu không, precision và PR-AUC sai ([`rba-data-card.md`](rba-data-card.md) mục 8).
- Trọng số dân số (`pop_weight`, bổ sung sau lần đánh giá đầu). Mẫu user lấy theo tầng (5% user chỉ đăng nhập 1 lần, 10% vài lần, 25% nhiều lần) nên user hoạt động nhiều bị đại diện thừa; tỉ lệ báo nhầm đo trên mẫu thô nghiêng về họ. `pop_weight = weight ÷ tỉ lệ lấy mẫu của tầng` quy mọi chỉ số (ROC/PR-AUC, FPR, số cảnh báo/ngày, chọn ngưỡng) về toàn bộ 4,3 triệu user. Bản đánh giá đầu dùng `weight`; kết luận của lần đánh giá đầu không đổi nhưng số thay đổi nhẹ, xem "Đính chính" trong [`ml-rba-evaluation.md#ket-qua`](ml-rba-evaluation.md#ket-qua).
- Khoảng tin cậy 95% cho mọi chỉ số (bootstrap 500 lần).
- Tách riêng user mới và user có lịch sử, vì 39,7% user RBA chỉ có 1 lần đăng nhập.
- Không chọn ngưỡng trên tập test. Mô hình có tham số học từ train; dừng sớm, chọn siêu tham số và ngưỡng chỉ dùng `val` (bài `attack_ip/val`, `attacker_val/*`); `test` và `late` chỉ để báo cáo. 141 ca ATO thật không bao giờ được dùng để học hay chọn.

### 2. Các bài kiểm tra

| Bài | Dương tính | Âm tính |
|---|---|---|
| `attack_ip/val`, `/test`, `/late` | dòng thuộc IP tấn công (**IP chưa từng thấy ở train**) | dòng bình thường cùng giai đoạn |
| `ato/future` | 38 ca ATO từ 09-11/2020 (tương lai so với train/val) | đăng nhập hợp lệ thành công giai đoạn test |
| `ato/all` | 130 ca ATO ngoài warm-up (nhìn lại, lạc quan hơn) | đăng nhập hợp lệ thành công train+val+test |
| `attacker/naive`, `/vpn`, `/targeted` | 2.000 / 1.995 / 1.916 đăng nhập kẻ tấn công mô phỏng, nạn nhân giai đoạn test | đăng nhập hợp lệ thành công của giai đoạn test **của tài khoản đã có lịch sử** (`u_n_success ≥ 1`, đúng như nạn nhân) |
| `attacker_val/*` | như trên, nạn nhân giai đoạn val, user khác | như trên, giai đoạn val, **chỉ để chọn mô hình, không báo cáo là kết quả** |

"Đăng nhập hợp lệ thành công" = thành công, không thuộc IP tấn công, không phải ATO. Đăng nhập thành công từ IP tấn công không được tính là âm tính: chúng có thể là tấn công chưa gắn nhãn, đưa vào sẽ phạt oan mô hình. Con số công bố chính cho ATO là `ato/future` (38 ca); `ato/all` chỉ là số phụ vì dùng cả các ca xảy ra trước thời điểm mô hình học xong. Bài `attacker/*` chỉ so với âm tính có lịch sử vì đăng nhập giả luôn thay thế một đăng nhập của tài khoản đã có lịch sử; so với cả tài khoản mới sẽ cho mô hình một lối tắt ("tài khoản mới = hợp lệ") không có ở tấn công thật.

### 3. Chỉ số

Cảnh báo khi điểm ≥ ngưỡng.

| Chỉ số | Ý nghĩa |
|---|---|
| ROC-AUC, PR-AUC | có trọng số, khớp `scikit-learn` (test kiểm chứng, kể cả khi có điểm bằng nhau) |
| Recall @ FPR 1% và 0,1% | bắt được bao nhiêu tấn công nếu chỉ chịu báo nhầm 1% (0,1%) đăng nhập hợp lệ |
| **Xác thực lại @ TPR 90% và 99%** | phải yêu cầu xác thực thêm bao nhiêu % đăng nhập hợp lệ để bắt được 90% (99%) tấn công, chỉ số chính của nghiên cứu RBA |
| Cảnh báo / 1.000 đăng nhập và / ngày | ở ngưỡng bắt được 90% / 99% dòng tấn công, quy về toàn bộ dân số user được chấm điểm (nhân lại tỉ lệ lấy mẫu theo tầng) |
| Theo mức lịch sử | với **một ngưỡng chung** cho FPR 1%: recall và tỉ lệ báo nhầm của user chưa có lịch sử / mỏng (1-4) / dày (≥5), user mới có bị thử thách oan nhiều hơn không |

### 4. Khoảng tin cậy

Bootstrap theo cụm dương tính: lấy mẫu lại các ca tấn công có hoàn lại (theo IP cho bài `attack_ip`, theo user cho ATO), giữ cố định tập âm tính. Lý do và giới hạn:

- ATO chỉ có 38-141 ca nên bất định của số liệu đến từ số ca dương tính hữu hạn; tập âm tính hàng trăm nghìn dòng đóng góp không đáng kể.
- Giữ tập âm tính cố định cho phép tính mỗi lần lấy mẫu trong O(P log P), nên 500 lần bootstrap chỉ mất vài giây.
- Các dòng cùng cụm (cùng IP tấn công, cùng user) không độc lập nên luôn được lấy cùng nhau.
- Khoảng tin cậy không phản ánh bất định do chọn mẫu user (mẫu 401 nghìn trên 4,3 triệu) và do một tập huấn luyện cụ thể.

### 5. Mô phỏng kẻ tấn công (theo Wiefling et al. 2022)

Chỉ có 38 ATO tương lai nên không đủ để kết luận chắc. Giao thức chuẩn của nghiên cứu RBA là chèn đăng nhập của kẻ tấn công giả định vào lịch sử của user hợp lệ. Mã: [`attackers.py`](../backend/ml/rba/attackers.py); kiểm định: [`audit.py`](../backend/ml/rba/audit.py).

Nạn nhân là một *đăng nhập gốc*: một đăng nhập hợp lệ, thành công của tài khoản đã có lịch sử (`u_n_success ≥ 1`), chọn ngẫu nhiên đều theo dòng trong giai đoạn (một user có thể bị chọn nhiều lần, đúng theo tỉ lệ đăng nhập của họ; chỉ user có ATO thật bị loại). Đăng nhập giả thay thế đăng nhập gốc đúng thời điểm đó, thành công (đã có mật khẩu), và khi tính đặc trưng đăng nhập gốc bị bỏ khỏi luồng sự kiện nên tổng số đếm toàn cục được bảo toàn. IP lấy từ một "người cho": đăng nhập thật đầu tiên của người khác thoả điều kiện, xảy ra sau thời điểm đó.

| Loại | Kẻ tấn công biết gì | Người cho phải | Thuộc tính đăng nhập giả |
|---|---|---|---|
| **Naive** | không gì cả | user khác | IP, ASN, quốc gia, UA, trình duyệt, OS, thiết bị của người cho |
| **VPN** | quốc gia của nạn nhân | user khác, cùng quốc gia với đăng nhập gốc | như naive |
| **Targeted** | toàn bộ hồ sơ phiên của nạn nhân, **trừ IP** | user khác, cùng ASN với đăng nhập gốc | quốc gia, ASN, UA, trình duyệt, OS, thiết bị **đúng bằng** đăng nhập gốc; chỉ IP là của người cho |

- Targeted là kẻ tấn công mạnh nhất có thể theo thuộc tính đăng nhập (cận trên sức mạnh, tức cận dưới của khả năng phát hiện): mọi đặc trưng liên quan hồ sơ nạn nhân (mới lạ, Freeman, độ hiếm) giống hệt đăng nhập gốc, chỉ còn IP khác.
- Đặc trưng tính bằng đúng pipeline (SQL đã chứng minh bằng test là bằng đặc tả), nên đặc trưng hạ tầng (hoạt động của IP/ASN quanh thời điểm) cũng thực tế.
- Tất định: cùng seed cho cùng kết quả. Nạn nhân không có người cho phù hợp trong 24 giờ sau (chủ yếu Targeted ở ASN hiếm) bị loại.
- Đăng nhập giả hoà lẫn về hạ tầng: IP/ASN là của một đăng nhập thật bất kỳ. Tấn công có dấu hiệu hạ tầng rõ (IP tấn công dò mật khẩu hàng loạt) do nhãn `Is Attack IP` và mô hình `gbm_attack_ip` phụ trách; bộ mô phỏng chỉ đo phần tấn công theo quan hệ với lịch sử của nạn nhân.

#### 5.1 Bài học: bảy lỗi "dấu vân tay" trong bộ mô phỏng (đã sửa)

Mô hình học từ kẻ tấn công mô phỏng dễ học cách mô phỏng thay vì cách tấn công. Phiên bản mô phỏng đầu tiên cho mô hình có giám sát đạt recall 100% kể cả với Targeted, dấu hiệu chắc chắn của lối tắt, không phải của mô hình giỏi. Từ đó có thêm `python -m ml.rba.audit` (mục 5.2) và lặp lại đến khi sạch. Mỗi lỗi bên dưới đều do audit chỉ ra:

| # | Thiết kế sai | Dấu hiệu audit | Sửa |
|---|---|---|---|
| 1 | Chèn 2-72 giờ sau một đăng nhập thật của nạn nhân | nhóm nhịp AUC 0,94 (khoảng cách giữa các lần đăng nhập ngắn hơn người thật) | thay thế đúng một đăng nhập thật, mốc chọn theo dòng |
| 2 | Mượn IP của đăng nhập người khác ngay **trước** mốc | 100% có "IP vừa được người khác dùng" (đăng nhập hợp lệ 43%); nhóm IP AUC 0,92 | người cho lấy **sau** mốc (đặc trưng chỉ nhìn sự kiện trước nên đăng nhập của người cho không nằm trong ngữ cảnh của đăng nhập giả) |
| 3 | IP hoàn toàn mới (chưa ai từng dùng) | nhóm IP AUC 0,96; độ hiếm 0,97-0,98 | IP thật của người cho |
| 4 | Hồ sơ Targeted = giá trị **hay gặp nhất** của nạn nhân | Freeman tách 38,8%, độ hiếm 32,9% ở FPR 1% (quen thuộc tối đa) | - |
| 5 | Hồ sơ Targeted = lần đăng nhập **gần nhất** | Freeman tách 31,6%: trong RBA tổng hợp **52% đăng nhập hợp lệ có UA mới** nên lần gần nhất là "quen mong manh" (llr_ua trung vị −5,1 so với +0,7 của đăng nhập hợp lệ) | hồ sơ = đúng đăng nhập gốc (không có lựa chọn nào làm lệch phân phối) |
| 6 | Mỗi user một nạn nhân; bộ val loại các user đã là nạn nhân ở bộ khác | user hoạt động nhiều vắng ở dương tính nhưng có ở âm tính (theo dòng) | chọn đăng nhập gốc đều theo dòng, cho phép cùng user nhiều lần |
| 7 | Chỉ **chèn** đăng nhập giả vào luồng sự kiện | nhóm độ hiếm tách 59-64% ở val (test ~6-9%, train ~15-18%): mỗi đăng nhập giả cộng thêm số đếm toàn cục mà đăng nhập thật không có; độ lệch vài phần vạn tích luỹ theo số đăng nhập giả và LightGBM (chia thùng theo phân vị, rất mịn ở vùng dày) học được | **bỏ đăng nhập gốc** khỏi luồng sự kiện (thay thế), tổng số đếm được bảo toàn |

#### 5.2 Kiểm định dấu vân tay (bắt buộc sau mỗi lần sinh)

```bash
cd backend
venv\Scripts\python.exe -m ml.rba.audit            # bộ test
venv\Scripts\python.exe -m ml.rba.audit trainval   # bộ huấn luyện và chọn mô hình, tách riêng train và val
```

Với mỗi kiểu kẻ tấn công và mỗi nhóm đặc trưng, huấn luyện một LightGBM nhỏ để tách đăng nhập giả khỏi đăng nhập hợp lệ thành công (của tài khoản đã có lịch sử, cùng giai đoạn), chấm trên các user chưa dùng khi học. Hai chỉ số: ROC-AUC và recall khi báo nhầm 1% đăng nhập hợp lệ (chỉ số quan trọng hơn: AUC bị chi phối bởi phần lớn phân phối, còn cảnh báo thật chỉ hoạt động ở FPR nhỏ). Đọc kết quả:

- Sáu nhóm `cur`, `history`, `rhythm`, `rarity`, `infra_ip`, `infra_asn` phải ≈ 0,5 (recall ≈ 1%): đăng nhập giả có cùng nhịp, lịch sử, hạ tầng, độ hiếm thuộc tính như một đăng nhập thật. Cao hơn hẳn (AUC ≥ 0,6 hoặc recall ≥ 10%) = còn dấu vân tay, phải sửa bộ mô phỏng trước khi huấn luyện.
- Hai nhóm `novelty`, `freeman` là tín hiệu tấn công thật (thuộc tính lạ so với lịch sử nạn nhân): cao với Naive/VPN.

Kết quả bộ test (5.911 đăng nhập giả từ 6.000 nạn nhân: 2.000 Naive / 1.995 VPN / 1.916 Targeted):

| ROC-AUC | n | tất cả | cur | history | rhythm | rarity | infra_ip | infra_asn | novelty | freeman |
|---|---|---|---|---|---|---|---|---|---|---|
| Naive | 2.000 | 0,968 | 0,517 | 0,502 | 0,506 | 0,483 | 0,515 | 0,521 | 0,926 | 0,945 |
| VPN | 1.995 | 0,963 | 0,492 | 0,501 | 0,513 | 0,492 | 0,528 | 0,505 | 0,910 | 0,932 |
| Targeted | 1.916 | 0,914 | 0,487 | 0,496 | 0,492 | 0,537 | 0,561 | 0,512 | 0,848 | 0,868 |

| Recall @ FPR 1% | tất cả | cur | history | rhythm | rarity | infra_ip | infra_asn | novelty | freeman |
|---|---|---|---|---|---|---|---|---|---|
| Naive | 56,0% | 0,2% | 1,6% | 0,8% | 0,5% | 1,0% | 0,6% | 26,7% | 41,9% |
| VPN | 48,3% | 0,0% | 1,3% | 1,0% | 1,2% | 0,8% | 1,2% | 7,2% | 27,3% |
| Targeted | 33,4% | 0,0% | 0,5% | 0,2% | 1,3% | 1,1% | 1,1% | 0,0% | 15,4% |

Sáu nhóm "không được phép tách" đều có AUC 0,48-0,56 và recall ≤ 1,6%. Bộ huấn luyện (11.739 đăng nhập giả ở train, 4.423 ở val) đạt cùng tiêu chí: các nhóm đó AUC 0,47-0,59, recall ≤ 1,7% (riêng `infra_asn` ở val 5,4-6,2%, còn chấp nhận được). Trước khi sửa lỗi 7 (chèn thay vì thay thế), nhóm `rarity` ở val có AUC 0,91-0,94 và recall 59-64%, đó là lý do kiểm định phải chạy tách theo giai đoạn và không thể bỏ qua.

Tín hiệu còn lại của Targeted (recall 33% ở mô hình `tất cả`, đến chủ yếu từ nhóm Freeman 15,4%) là tương tác thật giữa IP mới và khoảng cách thời gian, không phải dấu vân tay, xem mục 5.3.

Kiểm định có điều kiện (`python -m ml.rba.audit conditional`, thêm `trainval` cho train/val). Kẻ tấn công mô phỏng luôn dùng IP mới với tài khoản, còn chỉ ~41% đăng nhập hợp lệ như vậy; kiểm định trên chỉ so với *mọi* đăng nhập hợp lệ nên có thể bỏ sót chênh lệch chỉ lộ trong số đăng nhập dùng IP mới. Chế độ có điều kiện giữ lại ở cả hai phía chỉ các đăng nhập `new_ip = 1`. Kết quả (test; train và val tương tự): nhóm `infra_ip` AUC 0,67-0,72 (recall 10-13% ở FPR 1%), `rarity` 0,67-0,70 (7-8%), `rhythm` 0,65-0,67 (8-10%), `history` 0,57-0,59, `infra_asn` 0,57-0,59, `cur` 0,55. Theo tiêu chí ở trên (AUC ≥ 0,6 hoặc recall ≥ 10%), bộ mô phỏng không đạt ở `infra_ip` và `rarity`, lỗi thứ tám: IP mượn từ đăng nhập thật của người khác có lịch sử hoạt động nhiều hơn IP mới thật của người dùng hợp lệ (39-45% có lượt thử khác trong 24h so với 29%). `rhythm` chủ yếu là tương tác thật "IP mới × khoảng cách ngắn" (mục 5.3). Chi tiết, ảnh hưởng đến recall (tối đa khoảng 6-12 điểm) và cách sửa: [`ml-rba-evaluation.md#giai-thich`](ml-rba-evaluation.md#giai-thich) mục 6. Bài học: kiểm định tổng thể có thể ≈ 0,5 trong khi kiểm định có điều kiện vào đặc điểm xác định của kẻ tấn công lộ ra dấu vân tay, luôn kiểm cả hai.


#### 5.3 Giả định và giới hạn

- Giả định thời điểm. Kẻ tấn công đăng nhập *đúng nhịp của nạn nhân* (đúng thời điểm một đăng nhập thật của họ). Giả định này loại nhịp khỏi tín hiệu (bảo thủ với các luật/mô hình dựa nhịp) nhưng tạo ra tương tác "IP mới × khoảng cách ngắn từ lần thành công trước": đăng nhập hợp lệ hiếm khi đổi IP trong vài phút (P(IP mới) = 2,3% khi cách < 1 phút, 10,6% khi 10 phút-1 giờ, 74% khi > 30 ngày) còn kẻ tấn công mô phỏng có IP mới gần như 100% ở mọi khoảng cách. Đây là tín hiệu thật, nhưng độ lớn của nó phụ thuộc giả định. Kẻ tấn công đăng nhập ở thời điểm độc lập với nạn nhân sẽ tạo phân phối nhịp khác (dài hơn), không được đo ở đây.
- Hoà lẫn về hạ tầng (xem trên): kết quả không nói gì về khả năng bắt kẻ tấn công dùng IP/ASN có dấu hiệu bất thường (Tor, datacenter, proxy dùng chung nhiều tài khoản), phần đó thuộc luật hạ tầng và mô hình IP tấn công.
- Targeted là cận trên sức mạnh: kẻ tấn công biết trọn hồ sơ phiên nhưng không biết IP. Kẻ tấn công bắt chước cả IP (proxy trên máy nạn nhân, đánh cắp phiên) là giới hạn đã biết của mọi hệ thống chấm điểm rủi ro theo thuộc tính đăng nhập.
- Kết quả trên kẻ tấn công mô phỏng dùng để so sánh các mô hình với nhau, không phải bảo đảm ngoài đời. Bằng chứng ngoài duy nhất là 38 ca ATO thật của bộ dữ liệu (`ato/future`).
- Hai đăng nhập giả có thể chung ASN/IP nên ảnh hưởng nhẹ lên đặc trưng của nhau (vài nghìn dòng chèn trên 22 triệu sự kiện).
- Dấu vân tay có điều kiện chưa sửa (mục 5.2): kẻ tấn công mô phỏng luôn dùng IP mới và IP đó có lịch sử hoạt động nhiều hơn IP mới thật của người dùng hợp lệ; mọi recall trên kẻ tấn công mô phỏng là cận trên.

### 6. Tự kiểm chứng khung đánh giá

- Chỉ số khớp thư viện chuẩn: ROC-AUC và average precision có trọng số bằng `scikit-learn` đến 1e-12 (có điểm bằng nhau); recall@FPR và FPR@TPR khớp tính vét cạn trên đường cong ROC (`tests/test_rba_metrics.py`, 18 test).
- Mô hình ngẫu nhiên trên dữ liệu thật cho đúng kết quả lý thuyết, bằng chứng khung không tự tạo ra hiệu năng:

| Bài (điểm ngẫu nhiên) | ROC-AUC | PR-AUC | Tỉ lệ tấn công (trọng số dân số) |
|---|---|---|---|
| `attack_ip/val` | 0,493 [0,478-0,507] | 0,081 | 8,4% |
| `attack_ip/test` | 0,496 [0,490-0,503] | 0,077 | 7,9% |
| `attack_ip/late` | 0,499 [0,492-0,506] | 0,109 | 10,9% |
| `ato/future` | 0,471 [0,384-0,566] | 0,000 | (rất hiếm) |
| `attacker/naive`, `/vpn`, `/targeted` | 0,490 / 0,501 / 0,508 | 0,001 | (rất hiếm) |

PR-AUC của mô hình ngẫu nhiên trùng tỉ lệ tấn công có trọng số ở từng giai đoạn (`late` cao hơn: trôi phân phối thật), xác nhận cột `pop_weight` phục hồi đúng tỉ lệ. Recall tại FPR 1% = 0,8-1,5%, xác thực lại tại TPR 90% ≈ 89-91% và tại TPR 99% ≈ 96-99%, đúng như lý thuyết cho điểm không mang thông tin (số liệu sinh lại bằng `pop_weight`).

<a id="ket-qua"></a>

## Phần 2. Đánh giá mô hình học máy trên bộ RBA
Tài liệu trình bày kết quả của giai đoạn mở rộng học máy. Khung đo và cách đọc số liệu: [`ml-rba-evaluation.md#khung-danh-gia`](ml-rba-evaluation.md#khung-danh-gia). Bản chất dữ liệu (tổng hợp, không phải log thật): [`rba-data-card.md`](rba-data-card.md). Mô hình, dữ liệu học và giới hạn: [`model-card-rba.md`](model-card-rba.md). Bảng đầy đủ mọi mô hình × mọi bài, kèm khoảng tin cậy: [`ml-rba-evaluation.md#bang-day-du`](ml-rba-evaluation.md#bang-day-du).

> Cập nhật (28/09/2026): tài liệu gồm hai lớp số. Mục "Tóm tắt" và mục 1-2 phần lớn giữ nguyên bản trước (`hybrid`) để so 13 mô hình công bằng trên cùng một cấu hình. Mô hình đang dùng trong hệ thống là `hybrid_cp2` (bản chốt, [`ml-rba-evaluation.md#chot-mo-hinh`](ml-rba-evaluation.md#chot-mo-hinh): Isolation Forest bỏ nhóm `infra_ip`, `gbm_attacker_sim` chỉ 28 đặc trưng quan hệ với lịch sử), số của nó được thêm vào mỗi bảng lớn (dòng `hybrid_cp2`, nguồn [`hybrid_cp2.md`](../backend/ml/artifacts/rba_reports/hybrid_cp2.md), không tính lại) thay vì ghi đè số cũ. Đọc nhanh: mục "Tóm tắt vận hành (`hybrid_cp2`)" ngay dưới đây.

### Đính chính (21/09/2026): hai sai sót của báo cáo lần đánh giá đầu

Trong quá trình thực hiện đã phát hiện hai sai sót ở báo cáo lần đánh giá đầu. Cả hai đã sửa, mọi số liệu trong tài liệu này được sinh lại từ mã, số cũ không còn hiệu lực.

1. Trọng số dân số. Lần đánh giá đầu đo tỉ lệ báo nhầm trên mẫu user phân tầng (5% user chỉ đăng nhập 1 lần, 10% vài lần, 25% nhiều lần), tức nghiêng về user hoạt động nhiều. Nay mọi chỉ số dùng `pop_weight = weight ÷ tỉ lệ lấy mẫu của tầng` để quy về toàn bộ 4,3 triệu user. Kết luận của lần đánh giá đầu về ATO thật không đổi (ROC-AUC thay đổi tối đa 0,095 ở mô hình `random` trên 38 ca, do nhiễu; luật đã tinh chỉnh −0,03…−0,04).

2. Bộ mô phỏng kẻ tấn công của lần đánh giá đầu để lại "dấu vân tay". Khi huấn luyện mô hình trên kẻ tấn công mô phỏng, nó đạt recall 100% kể cả với kẻ tấn công Targeted bắt chước hoàn hảo, kết quả tốt quá mức là dấu hiệu của lối tắt, không phải của mô hình giỏi. Nhóm viết công cụ kiểm định ([`audit.py`](../backend/ml/rba/audit.py): huấn luyện một mô hình nhỏ để tách đăng nhập giả khỏi đăng nhập thật theo từng nhóm đặc trưng) và phát hiện bộ mô phỏng của lần đánh giá đầu tách được hoàn toàn (ROC-AUC 1,000; riêng nhóm nhịp 0,94, nhóm IP 0,92, nhóm lịch sử 0,74-0,76). Bộ mô phỏng phải qua bảy lần sửa (mỗi lần do kiểm định chỉ ra, liệt kê ở [`ml-rba-evaluation.md#khung-danh-gia`](ml-rba-evaluation.md#khung-danh-gia) mục 5.1) đến khi các nhóm nhịp/lịch sử/hạ tầng/độ hiếm đều ≈ 0,5. Hệ quả: mọi số của bài `attacker/*` ở lần đánh giá đầu sai, và định nghĩa Targeted đổi (nay: biết trọn hồ sơ phiên của nạn nhân, chỉ IP mới).

ROC-AUC của các baseline của lần đánh giá đầu trước và sau khi sửa (bộ mô phỏng mới, trọng số dân số):

| Mô hình | Naive: lần đầu → nay | VPN: lần đầu → nay | Targeted: lần đầu → nay | ATO thật tương lai: lần đầu → nay |
|---|---|---|---|---|
| `random` | 0,50 → 0,49 | 0,50 → 0,50 | 0,50 → 0,51 | 0,57 → 0,47 |
| `tier2_current` | 0,56 → 0,55 | 0,49 → 0,50 | 0,50 → 0,50 | 0,53 → 0,53 |
| `rules_tuned` | 0,67 → 0,55 | 0,57 → 0,51 | 0,62 → 0,53 | 0,78 → 0,74 |
| `freeman_all` | 0,91 → 0,93 | 0,87 → 0,91 | 0,46 → 0,67 | 0,77 → 0,76 |
| `isolation_forest` | 0,86 → 0,76 | 0,81 → 0,74 | 0,54 → 0,54 | 0,95 → 0,95 |

Kết luận của lần đánh giá đầu về ATO thật đứng vững (Isolation Forest > Freeman ≈ luật tinh chỉnh > Tier 2 ≈ ngẫu nhiên). Kết luận về kẻ tấn công mô phỏng đổi: Freeman không còn "dưới ngẫu nhiên" ở Targeted (0,67) và Isolation Forest kém Freeman xa hơn (0,76 so với 0,93 ở Naive).

### Tóm tắt

Các con số dưới đây đều ở FPR 1% (chỉ báo nhầm 1% đăng nhập hợp lệ), giai đoạn test, trọng số dân số:

| Họ tấn công | Tier 2 hiện tại | Luật đã tinh chỉnh | Freeman (học thuật) | Isolation Forest | LightGBM chuyên dụng | **Hybrid** |
|---|---|---|---|---|---|---|
| **ATO thật, tương lai (38 ca)** | 0% | 0% | 15,8% | **42,1%** | 0% (IP tấn công) / 0% (mô phỏng) | 26,3% |
| IP tấn công (test) | 0,2% | 3,9% | 0,3% | 0,7% | **15,0%** | 12,3% |
| Kẻ tấn công **Naive** (mô phỏng) | 1,1% | 5,4% | 35,0% | 11,8% | **59,1%** | 47,1% |
| Kẻ tấn công **VPN** (mô phỏng) | 1,2% | 0,1% | 26,5% | 6,0% | **50,9%** | 37,2% |
| Kẻ tấn công **Targeted** (mô phỏng) | 1,6% | 0,5% | 1,5% | 0,5% | **28,5%** | 17,8% |

1. Hybrid là mô hình duy nhất có khả năng phát hiện đáng kể ở cả ba họ. Bộ chấm điểm tầng 2 (Tier 2) của hệ thống khi đó gần như không phát hiện được gì trên bộ dữ liệu này (recall ≤ 1,6% ở mọi bài); luật tinh chỉnh chỉ khá ở IP tấn công.
2. Mỗi bộ phát hiện giỏi một họ, và không bộ nào giỏi hết: LightGBM học từ kẻ tấn công mô phỏng bắt 59/51/29% kẻ tấn công mô phỏng nhưng 0% ATO thật; LightGBM học từ nhãn IP tấn công bắt 15% IP tấn công (luật tinh chỉnh: 3,9%) nhưng 0% ATO thật; Isolation Forest không nhãn bắt 42% ATO thật nhưng ≤ 12% các họ khác. Hybrid ghép ba bộ phát hiện và giữ được phần lớn từng bộ.
3. Kết quả âm tính quan trọng: mô hình có giám sát không chuyển được sang ATO thật. Hai nguồn nhãn có sẵn (IP tấn công, kẻ tấn công mô phỏng) đều không giống ATO thật của bộ dữ liệu, vốn đến từ nhà mạng/quốc gia cực hiếm; chỉ bộ phát hiện không giám sát bắt được. Đây là lý do hybrid giữ Isolation Forest. (ATO thật trong RBA có thể mang đặc điểm nhân tạo của bộ dữ liệu, xem mục 8.)
4. Cá nhân hoá quyết định khả năng chống chiếm tài khoản: bỏ đặc trưng theo user thì ROC-AUC trên kẻ tấn công mô phỏng rơi về mức ngẫu nhiên (0,94 → 0,51), còn IP tấn công không đổi (0,86 → 0,90).
5. Hybrid không báo nhầm tài khoản mới nhiều hơn mức chung (0,56% ở ngưỡng chung cho FPR 1%; Isolation Forest 0,29%) nhưng cũng chưa có mô hình nào bắt được ATO ở tài khoản chưa có lịch sử (35% số ATO; 0/46 ở hybrid và mọi mô hình có giám sát, 1/46 ở Isolation Forest và Autoencoder). Đây là giới hạn chưa giải quyết.
6. Ngưỡng chọn trên val giữ đúng mức báo nhầm ở test và ở giai đoạn trôi phân phối (hybrid, mục tiêu 1%: 0,92% ở test, 0,85% ở late).

7. Kiểm chứng thêm ([`ml-rba-evaluation.md#kieu-tan-cong-moi`](ml-rba-evaluation.md#kieu-tan-cong-moi)): giấu một họ IP tấn công khỏi huấn luyện thì LightGBM gần như mất khả năng bắt họ đó (0,0-1,1% ở 5 trong 6 họ mà nó bắt được khi đã thấy); chỉ với kẻ tấn công mô phỏng mới tổng quát một phần (giữ 30-91%). Một luật một đặc trưng `rare_asn` (không học) bắt 65,8% ATO tương lai, hơn mọi mô hình ở đây.
8. Giải thích và ngưỡng vận hành ([`ml-rba-evaluation.md#giai-thich`](ml-rba-evaluation.md#giai-thich)): mỗi cảnh báo có tối đa 3 yếu tố (SHAP cho LightGBM, z-score cho bộ không giám sát) kèm "thường … → nay …"; xoá các yếu tố nêu ra làm mất 99-100% cảnh báo (ngẫu nhiên 49-90%) nhưng ba yếu tố chỉ là phần chủ đạo của điểm (bộ không giám sát: ~68%). Ngưỡng hybrid 2,410 / 3,365 cho ~102 / ~10 cảnh báo nhầm trên 10 nghìn đăng nhập hợp lệ thành công; độ chính xác của cảnh báo chỉ 0,26% nếu tấn công chiếm 1 trên 10.000 đăng nhập, và siết ngưỡng xuống 0,1% không cải thiện nó. Kiểm định dấu vân tay có điều kiện (so với đăng nhập hợp lệ cũng dùng IP mới) cho thấy bộ mô phỏng còn tách được ở nhóm IP/độ hiếm (AUC 0,67-0,72): mọi recall trên kẻ tấn công mô phỏng ở tài liệu này là cận trên (tối đa khoảng 6-12 điểm), ATO thật không bị ảnh hưởng.

Mọi kết luận chịu các giới hạn ở mục 8: dữ liệu tổng hợp, chỉ 38 ATO tương lai (khoảng tin cậy rộng), và kẻ tấn công mô phỏng là chuẩn so sánh, không phải bảo đảm.

### Tóm tắt vận hành (`hybrid_cp2`)

Từ khi chốt mô hình, hệ thống chạy `hybrid_cp2`, không phải `hybrid` ở bảng trên. Cùng khung đo (FPR 1%, test, trọng số dân số), số lấy thẳng từ [`hybrid_cp2.md`](../backend/ml/artifacts/rba_reports/hybrid_cp2.md) và [`ml-rba-evaluation.md#chot-mo-hinh`](ml-rba-evaluation.md#chot-mo-hinh), không tính lại:

| Họ tấn công | `hybrid` | **`hybrid_cp2` (vận hành)** | Đổi |
|---|---|---|---|
| ATO thật, tương lai (38 ca) | 26,3% [13-39] | **36,8% [21-51]** | tốt hơn, khoảng tin cậy còn chồng nhau |
| ATO thật, cả 130 ca | 23,8% | **31,5%** | tốt hơn |
| IP tấn công (test) | 12,3% | **12,4%** | không đổi (ứng viên bỏ `infra_asn` bị phủ quyết theo `late`) |
| IP tấn công (late, trôi phân phối) | 7,3% | **7,2%** | không đổi |
| Kẻ tấn công **Naive** (mô phỏng) | 47,1% | **36,4%** | kém hơn, đúng như dự kiến (mục 2 dưới) |
| Kẻ tấn công **VPN** (mô phỏng) | 37,2% | **27,0%** | kém hơn |
| Kẻ tấn công **Targeted** (mô phỏng) | 17,8% | **8,4%** | kém hơn nhiều nhất |

1. Đánh đổi có chủ đích, không phải hồi quy: `hybrid_cp2` bắt ATO thật tốt hơn bằng cách bỏ bớt nhóm đặc trưng hạ tầng IP/độ hiếm khỏi `gbm_attacker_sim` (lý do: kiểm định dấu vân tay cho thấy nhóm đó là "lối tắt" nhận ra IP mượn của kẻ tấn công mô phỏng, không phải hành vi tấn công thật, [`ml-rba-evaluation.md#chot-mo-hinh`](ml-rba-evaluation.md#chot-mo-hinh) mục 2). Recall trên kẻ tấn công mô phỏng giảm vì mất đúng lối tắt đó; số mới sát thực tế hơn, không phải mô hình yếu đi.
2. Cold-start (chưa có lịch sử) vẫn 0% recall trên `ato/future` ở `hybrid_cp2`, Bản chốt không giải quyết được khoảng trống lớn nhất đã nêu ở mục 4 dưới, dù cải thiện rõ ở tài khoản có lịch sử (mỏng 25% → 40%, dày 50% → 60%).
3. Ngưỡng vận hành đổi nhẹ: 2,410/3,365 → 2,391/3,345 (cp2); cảnh báo nhầm/10 nghìn đăng nhập 102/10 → 93/11. Chi tiết đầy đủ: [`ml-rba-evaluation.md#chot-mo-hinh`](ml-rba-evaluation.md#chot-mo-hinh) mục 6.
4. Bảng lớn ở mục 2-4 dưới đây giữ nguyên 13 mô hình bản trước (để so công bằng cùng cấu hình) và thêm dòng `hybrid_cp2` vào cuối mỗi bảng khi có số nguồn xác nhận, không suy ra hay nội suy số nào.

### 1. Các mô hình và cách chọn

Mười ba mô hình/luật đi qua đúng cùng 11 bài kiểm tra, khoảng tin cậy 95% (bootstrap 300 lần theo cụm dương tính). Mô tả đầy đủ và quy tắc chống rò rỉ: [`model-card-rba.md`](model-card-rba.md).

| Mô hình | Là gì | Học từ |
|---|---|---|
| `random` | điểm ngẫu nhiên (đường cơ sở tuyệt đối) | không |
| `tier2_current` | luật chấm điểm Tier 2 **hiện tại của hệ thống**, xấp xỉ bằng đặc trưng RBA (bỏ luật "lệch giờ" vì RBA không có giờ đáng tin) | không |
| `rules_tuned` | 18 luật ngưỡng, ngưỡng chọn trên train, trọng số hồi quy logistic | train (nhãn IP tấn công) |
| `freeman_all`, `freeman_no_ip` | baseline học thuật Freeman et al. 2016: tổng log-tỉ-số khả năng của 7 thuộc tính (có/không IP) | không |
| `isolation_forest`, `knn_distance`, `autoencoder` | bộ phát hiện bất thường không giám sát, học từ đăng nhập bình thường | train, không nhãn |
| `gbm_attack_ip` | LightGBM, nhãn `Is Attack IP` (chia theo nhóm IP) | train |
| `gbm_attacker_sim` | LightGBM, kẻ tấn công **mô phỏng** so với đăng nhập hợp lệ của tài khoản có lịch sử | train |
| `gbm_combined` | LightGBM, cả hai nguồn dương tính; tỉ trọng ρ chọn trên val | train |
| `gbm_combined_global` | như trên, chỉ đặc trưng toàn cục (đo giá trị của cá nhân hoá) | train |
| `hybrid` | báo động khi bất kỳ bộ phát hiện nào (`gbm_attack_ip`, `gbm_attacker_sim` có cổng, `isolation_forest` có cổng) thấy bằng chứng cực đoan; hiệu chỉnh trên val | train + val |

Chọn mô hình chỉ trên val (điểm chọn = 0,5 × PR-AUC bài IP tấn công + 0,5 × recall@FPR 1% trung bình 3 kẻ tấn công mô phỏng val; không dùng ATO thật, không dùng test):

| Mô hình | Điểm chọn (val) | AP IP tấn công (val) | Recall@FPR 1% Naive / VPN / Targeted (val) |
|---|---|---|---|
| `gbm_attack_ip` | 0.278 | 0.547 | 0.9% / 0.7% / 1.2% |
| `gbm_attacker_sim` | 0.330 | 0.218 | 56.5% / 46.7% / 29.5% |
| `gbm_combined` | 0.387 | 0.470 | 44.2% / 32.5% / 14.2% |
| `gbm_combined_global` | 0.274 | 0.540 | 0.6% / 0.6% / 1.0% |
| `knn_distance` | 0.081 | 0.086 | 13.7% / 7.4% / 1.3% |
| `autoencoder` | 0.075 | 0.089 | 13.2% / 4.6% / 0.9% |
| `isolation_forest` | 0.085 | 0.115 | 10.9% / 4.9% / 0.8% |
| `hybrid` | 0.363 | 0.402 | 45.9% / 33.9% / 17.3% |

Chọn ρ = 0,25 cho `gbm_combined` (thử ρ ∈ {0,25; 1}: điểm 0,387 và 0,364). Hybrid có điểm chọn thấp hơn `gbm_combined` (0,363 so với 0,387) vì phải chia ngân sách báo nhầm cho ba bộ phát hiện; hybrid vẫn được giữ làm mô hình chính vì (a) thiết kế đó được quyết định từ trước khi có kết quả, dựa trên việc mỗi họ tấn công cần một bộ phát hiện khác, và (b) `gbm_combined` không giữ được khả năng bắt ATO thật (mục 3). Nhóm không đổi thành phần hybrid theo kết quả trên test hay ATO.

### 2. Kết quả trên test

Giai đoạn test 09-11/2020 (tương lai so với train/val), ngưỡng và tham số không được chọn trên test. `attack_ip/late` (12/2020-02/2021) đo khả năng chịu trôi phân phối.

ROC-AUC

| Mô hình | `attack_ip/test` | `attack_ip/late` | `ato/future` | `ato/all` | `attacker/naive` | `attacker/vpn` | `attacker/targeted` |
|---|---|---|---|---|---|---|---|
| `random` | 0.496 | 0.499 | 0.471 | 0.460 | 0.490 | 0.501 | 0.508 |
| `tier2_current` | 0.501 | 0.504 | 0.532 | 0.532 | 0.554 | 0.501 | 0.503 |
| `rules_tuned` | 0.861 | 0.843 | 0.735 | 0.717 | 0.550 | 0.506 | 0.525 |
| `freeman_all` | 0.480 | 0.496 | 0.759 | 0.775 | 0.933 | 0.906 | 0.665 |
| `freeman_no_ip` | 0.422 | 0.438 | 0.709 | 0.729 | 0.902 | 0.860 | 0.496 |
| `isolation_forest` | 0.685 | 0.695 | 0.953 | 0.944 | 0.764 | 0.739 | 0.541 |
| `knn_distance` | 0.522 | 0.506 | 0.892 | 0.856 | 0.784 | 0.756 | 0.637 |
| `autoencoder` | 0.557 | 0.540 | 0.863 | 0.806 | 0.739 | 0.695 | 0.564 |
| `gbm_attack_ip` | 0.905 | 0.885 | 0.844 | 0.823 | 0.426 | 0.415 | 0.406 |
| `gbm_attacker_sim` | 0.676 | 0.685 | 0.724 | 0.697 | 0.968 | 0.958 | 0.907 |
| `gbm_combined` | 0.862 | 0.816 | 0.850 | 0.798 | 0.944 | 0.932 | 0.859 |
| `gbm_combined_global` | 0.900 | 0.873 | 0.817 | 0.791 | 0.512 | 0.525 | 0.501 |
| `hybrid` | 0.822 | 0.794 | 0.923 | 0.892 | 0.934 | 0.919 | 0.835 |
| **`hybrid_cp2` (vận hành)** | 0.827 | 0.799 | **0.934** | **0.903** | 0.896 | 0.884 | 0.742 |

Recall khi báo nhầm 1% đăng nhập hợp lệ

| Mô hình | `attack_ip/test` | `attack_ip/late` | `ato/future` | `ato/all` | `attacker/naive` | `attacker/vpn` | `attacker/targeted` |
|---|---|---|---|---|---|---|---|
| `random` | 0.8% | 0.9% | 0.0% | 1.5% | 1.1% | 0.9% | 0.9% |
| `tier2_current` | 0.2% | 0.5% | 0.0% | 0.0% | 1.1% | 1.2% | 1.6% |
| `rules_tuned` | 3.9% | 1.6% | 0.0% | 0.0% | 5.4% | 0.1% | 0.5% |
| `freeman_all` | 0.3% | 0.2% | 15.8% | 15.4% | 35.0% | 26.5% | 1.5% |
| `freeman_no_ip` | 0.3% | 0.2% | 15.8% | 13.8% | 32.4% | 22.0% | 0.8% |
| `isolation_forest` | 0.7% | 2.2% | 42.1% | 43.1% | 11.8% | 6.0% | 0.5% |
| `knn_distance` | 1.0% | 2.3% | 18.4% | 20.8% | 14.2% | 8.2% | 0.9% |
| `autoencoder` | 0.5% | 1.9% | 13.2% | 17.7% | 11.4% | 4.4% | 1.2% |
| `gbm_attack_ip` | 15.0% | 11.1% | 0.0% | 0.0% | 1.1% | 1.1% | 0.7% |
| `gbm_attacker_sim` | 4.0% | 3.3% | 0.0% | 0.0% | 59.1% | 50.9% | 28.5% |
| `gbm_combined` | 13.2% | 9.4% | 7.9% | 8.5% | 49.1% | 39.1% | 16.6% |
| `gbm_combined_global` | 14.5% | 9.8% | 0.0% | 0.0% | 0.8% | 0.6% | 0.7% |
| `hybrid` | 12.3% | 7.3% | 26.3% | 23.8% | 47.1% | 37.2% | 17.8% |
| **`hybrid_cp2` (vận hành)** | 12.4% | 7.2% | **36.8%** | **31.5%** | 36.4% | 27.0% | 8.4% |

Recall khi báo nhầm 0,1% đăng nhập hợp lệ

| Mô hình | `attack_ip/test` | `attack_ip/late` | `ato/future` | `ato/all` | `attacker/naive` | `attacker/vpn` | `attacker/targeted` |
|---|---|---|---|---|---|---|---|
| `random` | 0.1% | 0.1% | 0.0% | 0.0% | 0.1% | 0.1% | 0.1% |
| `tier2_current` | 0.0% | 0.0% | 0.0% | 0.0% | 0.2% | 0.0% | 0.0% |
| `rules_tuned` | 0.6% | 0.6% | 0.0% | 0.0% | 5.4% | 0.1% | 0.0% |
| `freeman_all` | 0.0% | 0.1% | 0.0% | 0.8% | 13.4% | 8.5% | 0.1% |
| `freeman_no_ip` | 0.0% | 0.0% | 0.0% | 1.5% | 12.8% | 7.2% | 0.0% |
| `isolation_forest` | 0.1% | 1.4% | 5.3% | 6.2% | 1.8% | 0.7% | 0.0% |
| `knn_distance` | 0.1% | 1.4% | 0.0% | 0.8% | 1.6% | 0.6% | 0.0% |
| `autoencoder` | 0.1% | 1.5% | 0.0% | 0.8% | 2.1% | 0.5% | 0.0% |
| `gbm_attack_ip` | 9.7% | 3.1% | 0.0% | 0.0% | 0.0% | 0.1% | 0.1% |
| `gbm_attacker_sim` | 0.3% | 0.3% | 0.0% | 0.0% | 32.0% | 22.8% | 8.9% |
| `gbm_combined` | 7.2% | 1.8% | 0.0% | 0.0% | 25.4% | 17.0% | 3.1% |
| `gbm_combined_global` | 8.1% | 1.2% | 0.0% | 0.0% | 0.1% | 0.0% | 0.1% |
| `hybrid` | 4.2% | 2.1% | 2.6% | 3.1% | 25.1% | 15.7% | 5.0% |
| **`hybrid_cp2` (vận hành)** | 4.3% | 2.1% | **7.9%** | **6.2%** | 17.1% | 11.0% | 1.5% |

Tỉ lệ đăng nhập hợp lệ phải xác thực lại để bắt 90% tấn công

| Mô hình | `attack_ip/test` | `attack_ip/late` | `ato/future` | `ato/all` | `attacker/naive` | `attacker/vpn` | `attacker/targeted` |
|---|---|---|---|---|---|---|---|
| `random` | 89.1% | 90.3% | 89.8% | 90.0% | 91.1% | 90.3% | 89.5% |
| `tier2_current` | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% |
| `rules_tuned` | 25.4% | 26.3% | 47.1% | 45.7% | 87.6% | 92.8% | 76.6% |
| `freeman_all` | 91.6% | 89.9% | 74.1% | 62.2% | 20.1% | 26.6% | 62.5% |
| `freeman_no_ip` | 94.1% | 93.1% | 92.3% | 80.5% | 28.5% | 40.4% | 88.1% |
| `isolation_forest` | 60.6% | 57.4% | 17.5% | 12.6% | 62.8% | 61.7% | 83.5% |
| `knn_distance` | 85.5% | 86.7% | 45.1% | 46.9% | 59.4% | 65.7% | 79.2% |
| `autoencoder` | 80.6% | 80.3% | 50.9% | 56.1% | 67.1% | 72.8% | 84.5% |
| `gbm_attack_ip` | 17.7% | 23.3% | 24.5% | 21.1% | 97.8% | 97.8% | 97.8% |
| `gbm_attacker_sim` | 69.5% | 69.8% | 49.2% | 51.4% | 9.7% | 13.4% | 28.3% |
| `gbm_combined` | 24.2% | 36.1% | 39.8% | 37.3% | 19.4% | 21.7% | 37.7% |
| `gbm_combined_global` | 18.1% | 25.0% | 20.2% | 19.7% | 89.2% | 87.3% | 90.1% |
| `hybrid` | 31.1% | 39.0% | 25.0% | 26.8% | 21.4% | 27.1% | 46.8% |
| **`hybrid_cp2` (vận hành)** | 30.4% | 38.1% | **25.2%** | **22.7%** | 34.6% | 37.1% | 60.7% |

Nhận xét:

- IP tấn công. `gbm_attack_ip` đạt ROC-AUC 0,905 và PR-AUC 0,441 trên test (luật tinh chỉnh: 0,861 và 0,280; Tier 2: 0,501), recall@FPR 1% là 15,0% so với 3,9% và 9,7% so với 0,6% ở FPR 0,1%. Giai đoạn `late` (trôi phân phối: tỉ lệ tấn công 7,9% → 10,9%) giảm còn 0,885 / 11,1% nhưng vẫn hơn luật tinh chỉnh (0,843 / 1,6%). Nhưng 15% recall ở FPR 1% là thấp về giá trị tuyệt đối: nhiều dòng tấn công trông giống đăng nhập bình thường nếu chỉ nhìn từng dòng; chặn theo IP (blocklist) là phần bổ sung, không phải thứ mô hình thay thế. Freeman (0,480) không có tín hiệu vì so sánh với lịch sử user, còn lưu lượng tấn công phần lớn nhắm vào tài khoản chưa có lịch sử.
- Kẻ tấn công mô phỏng. `gbm_attacker_sim` bắt 59,1% / 50,9% / 28,5% (Naive/VPN/Targeted) ở FPR 1%, so với Freeman 35,0% / 26,5% / 1,5% và luật tinh chỉnh 5,4% / 0,1% / 0,5%. Lưu ý công bằng: mô hình này được huấn luyện trên cùng họ mô phỏng (kẻ tấn công khác, nạn nhân khác, giai đoạn khác) nên có lợi thế so với các baseline không học từ đó. Tín hiệu Targeted (mimic hoàn hảo trừ IP) đến từ tương tác "IP mới × khoảng cách ngắn từ lần thành công trước", tín hiệu thật nhưng phụ thuộc giả định kẻ tấn công đăng nhập đúng nhịp của nạn nhân ([`ml-rba-evaluation.md#khung-danh-gia`](ml-rba-evaluation.md#khung-danh-gia) mục 5.3).
- ATO thật: mục 3.

### 3. ATO thật: bằng chứng ngoài duy nhất

141 ca ATO thật không bao giờ được dùng để học hay chọn. Con số công bố chính là 38 ca ở tương lai (`ato/future`); `ato/all` (130 ca sau warm-up) chỉ là số phụ vì gồm cả ca xảy ra trước thời điểm mô hình học xong.

ROC-AUC (khoảng tin cậy 95%)

| Mô hình | `ato/future` | `ato/all` |
|---|---|---|
| `random` | 0.471 [0.38-0.57] | 0.460 [0.41-0.51] |
| `tier2_current` | 0.532 [0.51-0.57] | 0.532 [0.51-0.55] |
| `rules_tuned` | 0.735 [0.69-0.78] | 0.717 [0.69-0.74] |
| `freeman_all` | 0.759 [0.66-0.83] | 0.775 [0.73-0.81] |
| `freeman_no_ip` | 0.709 [0.58-0.81] | 0.729 [0.68-0.78] |
| `isolation_forest` | 0.953 [0.93-0.97] | 0.944 [0.92-0.96] |
| `knn_distance` | 0.892 [0.83-0.94] | 0.856 [0.82-0.89] |
| `autoencoder` | 0.863 [0.79-0.92] | 0.806 [0.77-0.84] |
| `gbm_attack_ip` | 0.844 [0.80-0.87] | 0.823 [0.80-0.84] |
| `gbm_attacker_sim` | 0.724 [0.68-0.76] | 0.697 [0.67-0.72] |
| `gbm_combined` | 0.850 [0.79-0.90] | 0.798 [0.77-0.82] |
| `gbm_combined_global` | 0.817 [0.79-0.83] | 0.791 [0.76-0.82] |
| `hybrid` | 0.923 [0.87-0.96] | 0.892 [0.86-0.92] |
| **`hybrid_cp2` (vận hành)** | **0.934 [0.89-0.97]** | **0.903 [0.87-0.93]** |

Recall @ FPR 1% (khoảng tin cậy 95%)

| Mô hình | `ato/future` | `ato/all` |
|---|---|---|
| `random` | 0.0% [0%-0%] | 1.5% [0%-4%] |
| `tier2_current` | 0.0% [0%-0%] | 0.0% [0%-0%] |
| `rules_tuned` | 0.0% [0%-0%] | 0.0% [0%-0%] |
| `freeman_all` | 15.8% [7%-29%] | 15.4% [9%-21%] |
| `freeman_no_ip` | 15.8% [7%-29%] | 13.8% [8%-20%] |
| `isolation_forest` | 42.1% [26%-55%] | 43.1% [34%-51%] |
| `knn_distance` | 18.4% [8%-32%] | 20.8% [15%-27%] |
| `autoencoder` | 13.2% [3%-25%] | 17.7% [12%-23%] |
| `gbm_attack_ip` | 0.0% [0%-0%] | 0.0% [0%-0%] |
| `gbm_attacker_sim` | 0.0% [0%-0%] | 0.0% [0%-0%] |
| `gbm_combined` | 7.9% [0%-17%] | 8.5% [5%-13%] |
| `gbm_combined_global` | 0.0% [0%-0%] | 0.0% [0%-0%] |
| `hybrid` | 26.3% [13%-39%] | 23.8% [16%-32%] |
| **`hybrid_cp2` (vận hành)** | **36.8% [21%-51%]** | **31.5% [24%-40%]** |

- Isolation Forest không nhãn là mô hình tốt nhất trên ATO thật: ROC-AUC 0,953 [0,93-0,97], bắt 42,1% [26-55%] ca ở FPR 1%. Hybrid 0,923 [0,87-0,96], 26,3% [13-39%]; khoảng tin cậy của hai mô hình chồng nhau nên không kết luận được chúng khác nhau. Cả hai hơn rõ Freeman (0,759 [0,66-0,83], 15,8%), luật tinh chỉnh (0,735, 0%) và Tier 2 (0,532, 0%).
- `hybrid_cp2` thu hẹp khoảng cách với Isolation Forest riêng lẻ: 0,934 [0,89-0,97] và 36,8% [21-51%] so với Isolation Forest gốc 0,953/42,1%, vẫn chồng khoảng tin cậy, không kết luận được khác nhau. Lý do cải thiện so với `hybrid` Isolation Forest thành phần đổi sang bản `_cp2` (bỏ nhóm `infra_ip`, tự nó đạt 57,9% [42-74%] trên `ato/future`, [`ml-rba-evaluation.md#chot-mo-hinh`](ml-rba-evaluation.md#chot-mo-hinh) mục 3); hybrid không đạt full 57,9% vì ngưỡng ghép còn phải chia ngân sách báo nhầm cho `ip_tan_cong` và `chiem_tai_khoan`.
- Các mô hình có giám sát không chuyển sang ATO thật ở FPR thấp: `gbm_attack_ip` và `gbm_attacker_sim` đạt ROC-AUC 0,84 và 0,72 nhưng recall@FPR 1% bằng 0%; `gbm_combined` 7,9%. Nguyên nhân (xác nhận ở [`ml-rba-evaluation.md#kieu-tan-cong-moi`](ml-rba-evaluation.md#kieu-tan-cong-moi) mục 4.3 và 5.1: bỏ nhóm độ hiếm/mới lạ/ASN làm Isolation Forest mất khả năng bắt ATO): ATO thật của bộ dữ liệu dùng nhà mạng và quốc gia cực hiếm (trung vị nhà mạng của chúng có 0 lượt thử trong 24 giờ trước, so với 14.463 của đăng nhập hợp lệ), khác cả lưu lượng IP tấn công (đông, nhiều lượt) lẫn kẻ tấn công mô phỏng (mượn nhà mạng phổ biến của đăng nhập thật); Isolation Forest coi "hiếm" là bất thường nên bắt được. Kẻ tấn công ngoài đời hay dùng nhà mạng phổ biến hơn, nên điểm cao của Isolation Forest trên ATO thật của bộ dữ liệu này có thể lạc quan so với thực tế.
- Thành phần nào làm nên kết quả hybrid (ngưỡng hybrid chọn trên val cho FPR 1%): trong 26,3% ATO thật hybrid bắt được, 23,7 điểm phần trăm do `bat_thuong` (Isolation Forest) và 2,6 do `chiem_tai_khoan`; `ip_tan_cong` không bắt ca nào. Ngược lại 11,8/12,0 điểm phần trăm IP tấn công do `ip_tan_cong`, và gần như toàn bộ kẻ tấn công mô phỏng do `chiem_tai_khoan` (mục 6).

### 4. Cá nhân hoá và tài khoản mới (cold-start)

Cá nhân hoá. `gbm_combined_global` chỉ dùng đặc trưng toàn cục (không có lịch sử theo user); `gbm_combined` dùng cả 50:

| Bài | ROC-AUC `gbm_combined` | ROC-AUC chỉ toàn cục | Recall@FPR 1% `gbm_combined` | Recall@FPR 1% chỉ toàn cục |
|---|---|---|---|---|
| IP tấn công (test) | 0,862 | 0,900 | 13,2% | 14,5% |
| ATO thật tương lai | 0,850 | 0,817 | 7,9% | 0% |
| Naive (mô phỏng) | 0,944 | 0,512 | 49,1% | 0,8% |
| VPN (mô phỏng) | 0,932 | 0,525 | 39,1% | 0,6% |
| Targeted (mô phỏng) | 0,859 | 0,501 | 16,6% | 0,7% |

Chiếm tài khoản là bài toán về quan hệ giữa đăng nhập và lịch sử của tài khoản: không có đặc trưng theo user thì mô hình không phân biệt được (0,5). Ngược lại lưu lượng tấn công IP hàng loạt không cần cá nhân hoá (mô hình toàn cục còn nhỉnh hơn một chút: 0,900 so với 0,862).

Tài khoản mới ở ngưỡng chung cho FPR 1% (recall / tỉ lệ báo nhầm; 39,7% user RBA chỉ có 1 lần đăng nhập):

Theo mức lịch sử của tài khoản: bài `ato/future`, ngưỡng chung cho FPR 1% (recall / báo nhầm)

| Mô hình | Chưa có lịch sử | Mỏng (1-4) | Dày (≥5) |
|---|---|---|---|
| `tier2_current` | 0% / 0.09% | 0% / 0.00% | 0% / 0.00% |
| `rules_tuned` | 0% / 0.00% | 0% / 0.97% | 0% / 0.15% |
| `freeman_all` | 0% / 0.00% | 10% / 0.02% | 40% / 2.11% |
| `isolation_forest` | 0% / 0.29% | 50% / 1.07% | 60% / 1.22% |
| `gbm_combined` | 0% / 0.76% | 5% / 0.71% | 20% / 1.31% |
| `gbm_combined_global` | 0% / 2.29% | 0% / 1.05% | 0% / 0.46% |
| `hybrid` | 0% / 0.56% | 25% / 0.90% | 50% / 1.24% |
| **`hybrid_cp2` (vận hành)** | **0% / 0.50%** | **40% / 0.84%** | **60% / 1.31%** |

Theo mức lịch sử của tài khoản: bài `ato/all`, ngưỡng chung cho FPR 1% (recall / báo nhầm)

| Mô hình | Chưa có lịch sử | Mỏng (1-4) | Dày (≥5) |
|---|---|---|---|
| `tier2_current` | 0% / 0.05% | 0% / 0.00% | 0% / 0.00% |
| `rules_tuned` | 0% / 2.51% | 0% / 0.56% | 0% / 0.13% |
| `freeman_all` | 0% / 0.00% | 10% / 0.06% | 44% / 2.81% |
| `isolation_forest` | 2% / 0.36% | 64% / 1.08% | 68% / 1.38% |
| `gbm_combined` | 0% / 0.95% | 4% / 0.89% | 26% / 1.16% |
| `gbm_combined_global` | 0% / 1.92% | 0% / 0.99% | 0% / 0.34% |
| `hybrid` | 0% / 0.54% | 26% / 0.95% | 53% / 1.39% |
| **`hybrid_cp2` (vận hành)** | **0% / 0.47%** | **42% / 0.89%** | **59% / 1.51%** |

- Với hybrid và các bộ phát hiện dựa vào lịch sử (Isolation Forest, kNN, Freeman), tài khoản chưa có lịch sử không bị báo nhầm nhiều hơn mức chung (hybrid 0,56%, Isolation Forest 0,29%, thấp hơn 1%): không có lịch sử thì ít gì để coi là "lạ". Ngoại lệ: mô hình chỉ có đặc trưng toàn cục (`gbm_combined_global` 2,29%) và `gbm_attack_ip` (2,14%) báo nhầm nhóm này nhiều gấp đôi mức chung; trong hybrid, `gbm_attacker_sim` (5,5% ở nhóm này) bị chặn bằng cổng "đã có lịch sử" chính vì lý do đó.
- Nhưng không mô hình nào bắt được ATO ở tài khoản chưa có lịch sử (0/8 ở `ato/future`; tối đa 1/46 ở `ato/all`). `hybrid_cp2` không thay đổi kết luận này (vẫn 0/8 ở `ato/future`, 0/46 ở `ato/all`, [`hybrid_cp2.md`](../backend/ml/artifacts/rba_reports/hybrid_cp2.md)): Bản chốt cải thiện tài khoản có lịch sử, không đụng tới cold-start. Chẩn đoán thêm: Isolation Forest chỉ trên đặc trưng toàn cục (hạ tầng, độ hiếm) đạt ROC-AUC 0,947 nhưng recall@FPR 1% cũng chỉ 5,3% (6,5% ở nhóm chưa có lịch sử), nên không đưa nó vào hybrid như một "fallback", nó không giải quyết được vấn đề. Cold-start vẫn là khoảng trống lớn nhất, 35% số ATO nằm ở đây; hướng khả dĩ: luật hạ tầng và ngân sách xác thực lại riêng cho tài khoản mới.
- Với tấn công mô phỏng (luôn nhắm tài khoản có lịch sử), mô hình bắt tốt hơn ở tài khoản dày (≥ 5 lần thành công) so với mỏng (1-4):

Theo mức lịch sử của tài khoản: bài `attacker/naive`, ngưỡng chung cho FPR 1% (recall / báo nhầm)

| Mô hình | Chưa có lịch sử | Mỏng (1-4) | Dày (≥5) |
|---|---|---|---|
| `tier2_current` | - | 2% / 1.42% | 1% / 0.57% |
| `rules_tuned` | - | 5% / 0.97% | 6% / 0.15% |
| `freeman_all` | - | 2% / 0.02% | 47% / 1.73% |
| `isolation_forest` | - | 5% / 0.91% | 14% / 1.07% |
| `gbm_combined` | - | 33% / 0.67% | 55% / 1.25% |
| `gbm_combined_global` | - | 1% / 1.53% | 1% / 0.60% |
| `hybrid` | - | 36% / 0.82% | 51% / 1.13% |
| **`hybrid_cp2` (vận hành)** | - | **23% / 0.75%** | **41% / 1.18%** |

### 5. Chuyển ngưỡng và hiệu chỉnh xác suất

Chuyển ngưỡng. Chọn ngưỡng chỉ trên đăng nhập hợp lệ của `val` cho FPR mục tiêu, rồi áp nguyên ngưỡng ấy lên test và late (không chọn lại). Tỉ lệ báo nhầm thực tế và recall, `hybrid` và `hybrid_cp2` (vận hành), số cp2 chạy trực tiếp `ml.rba.analysis hybrid_cp2`:

| Họ bài | Mô hình | FPR mục tiêu 1% → thực tế | Recall | FPR mục tiêu 0,1% → thực tế | Recall |
|---|---|---|---|---|---|
| IP tấn công (test) | `hybrid` | 0,92% | 12,1% | 0,08% | 3,9% |
| IP tấn công (test) | **`hybrid_cp2`** | 0,84% | **12,2%** | 0,08% | 3,9% |
| IP tấn công (late, trôi phân phối) | `hybrid` | 0,85% | 7,1% | 0,09% | 2,1% |
| IP tấn công (late, trôi phân phối) | **`hybrid_cp2`** | 0,86% | 7,1% | 0,10% | 2,1% |
| ATO thật (tương lai, 38 ca) | `hybrid` | 1,02% | 26,3% | 0,10% | 2,6% |
| ATO thật (tương lai, 38 ca) | **`hybrid_cp2`** | 0,93% | **31,6%** | 0,11% | **7,9%** |
| ATO thật (tất cả, 130 ca) | `hybrid` | 0,85% | 20,8% | 0,08% | 2,3% |
| ATO thật (tất cả, 130 ca) | **`hybrid_cp2`** | 0,84% | **29,2%** | 0,09% | **6,2%** |
| Naive (mô phỏng, test) | `hybrid` | 1,04% | 47,8% | 0,12% | 26,2% |
| Naive (mô phỏng, test) | **`hybrid_cp2`** | 0,96% | 35,8% | 0,12% | 18,4% |
| VPN (mô phỏng, test) | `hybrid` | 1,04% | 37,6% | 0,12% | 17,2% |
| VPN (mô phỏng, test) | **`hybrid_cp2`** | 0,96% | 26,5% | 0,12% | 11,8% |
| Targeted (mô phỏng, test) | `hybrid` | 1,04% | 18,5% | 0,12% | 5,6% |
| Targeted (mô phỏng, test) | **`hybrid_cp2`** | 0,96% | 8,1% | 0,12% | 1,8% |

Ngưỡng của cả hai bản giữ đúng mức báo nhầm mục tiêu (0,84-1,04% khi đích 1%; 0,08-0,12% khi đích 0,1%) kể cả ở giai đoạn trôi phân phối `late`; recall thì giảm khi trôi phân phối (IP tấn công `hybrid_cp2` 12,2% → 7,1%). Điều này nhờ hiệu chỉnh từng thành phần bằng phân phối điểm của đăng nhập hợp lệ trên val. `hybrid_cp2` bắt ATO thật rõ rệt hơn ở cả hai ngưỡng khi ngưỡng chuyển từ val (31,6%/7,9% so với 26,3%/2,6%), nhất quán với mục 3 và [`ml-rba-evaluation.md#chot-mo-hinh`](ml-rba-evaluation.md#chot-mo-hinh). Với LightGBM đơn lẻ, ngưỡng chọn trên val cũng bảo thủ: `gbm_attack_ip` (mục tiêu 1%) cho FPR 0,35% ở test và 0,33% ở late; `gbm_attacker_sim` cho 1,01% trên kẻ tấn công mô phỏng (đúng mục tiêu).

Hiệu chỉnh xác suất. Hồi quy isotonic học trên val biến điểm `gbm_attack_ip` thành xác suất một dòng thuộc IP tấn công. Trên test, Brier score 0,0532 (isotonic), 0,0604 (xác suất thô), 0,0726 (đoán theo tỉ lệ trung bình); bảng độ tin cậy theo phân vị (nhóm cao nhất: dự đoán 33,2%, thực tế 34,4%; nhóm 9: 9,3% và 8,6%) cho thấy xác suất đáng tin ở vùng cảnh báo. Ở `late`, xác suất dưới ước lượng (nhóm 9: dự đoán 14,6%, thực tế 21,0%; nhóm 10: 34,7% và 38,4%) vì tỉ lệ tấn công thật tăng từ 8,4% (val) lên 10,9%: xác suất cần hiệu chỉnh lại định kỳ khi phân phối trôi.

### 6. Ai bắt được gì: đóng góp của từng thành phần hybrid

Ngưỡng hybrid chọn trên đăng nhập hợp lệ thành công của val cho FPR 1%. Mỗi ô là phần ca dương tính được thành phần đó báo (thành phần có xác suất đuôi nhỏ nhất); dòng đầu là phần đăng nhập hợp lệ bị báo nhầm do từng thành phần. Bản `hybrid`:

| Bài | Ca dương | Recall | `ip_tan_cong` | `chiem_tai_khoan` | `bat_thuong` |
|---|---|---|---|---|---|
| đăng nhập hợp lệ thành công (val) | - | báo nhầm 1,00% | 0,3% | 0,3% | 0,4% |
| `attack_ip/test` | 5.709 | 12,0% | 11,8% | 0,1% | 0,1% |
| `ato/future` | 38 | 26,3% | 0,0% | 2,6% | 23,7% |
| `ato/all` | 130 | 20,8% | 0,0% | 1,5% | 19,2% |
| `attacker/naive` | 2.000 | 48,9% | 0,0% | 47,2% | 1,7% |
| `attacker/vpn` | 1.995 | 39,7% | 0,1% | 38,0% | 1,6% |
| `attacker/targeted` | 1.916 | 19,4% | 0,2% | 19,1% | 0,1% |

Phân công rõ ràng: mỗi họ tấn công do đúng một bộ phát hiện gánh, các bộ còn lại gần như chỉ tốn ngân sách báo nhầm (mỗi bộ chiếm 0,3-0,4% trong 1%). Đó là cái giá của việc ghép bằng "bất kỳ bộ nào báo động": recall của hybrid trên từng họ thấp hơn bộ phát hiện chuyên dụng ở cùng tổng FPR (IP tấn công 12,3% so với 15,0%; Naive 47,1% so với 59,1%; ATO thật 26,3% so với 42,1%). Ghép bằng mô hình học (stacking) trên val có thể lấy lại một phần, chưa làm.

Bản `hybrid_cp2` (vận hành): cùng khung đo, chạy trực tiếp `ml.rba.analysis hybrid_cp2`, không tính lại:

| Bài | Ca dương | Recall | `ip_tan_cong` | `chiem_tai_khoan` | `bat_thuong` |
|---|---|---|---|---|---|
| đăng nhập hợp lệ thành công (val) | - | báo nhầm 1,00% | 0,3% | 0,3% | 0,4% |
| `attack_ip/test` | 5.709 | 12,1% | 11,8% | 0,1% | 0,2% |
| `ato/future` | 38 | **31,6%** | 0,0% | 2,6% | **28,9%** |
| `ato/all` | 130 | **29,2%** | 0,0% | 3,8% | **25,4%** |
| `attacker/naive` | 2.000 | 37,0% | 0,0% | 35,9% | 1,1% |
| `attacker/vpn` | 1.995 | 27,4% | 0,2% | 25,9% | 1,4% |
| `attacker/targeted` | 1.916 | 8,7% | 0,2% | 8,5% | 0,0% |

Phân công theo thành phần không đổi về chất (mỗi họ vẫn do đúng một bộ gánh), nhưng `bat_thuong` (Isolation Forest, đổi sang bản `_cp2` bỏ nhóm `infra_ip`) gánh nhiều hơn hẳn trên ATO thật (23,7 → 28,9 điểm phần trăm ở `ato/future`, 19,2 → 25,4 ở `ato/all`) trong khi `chiem_tai_khoan` (đổi sang `gbm_attacker_sim_cp2`, chỉ 28 đặc trưng quan hệ với lịch sử) gánh ít hơn hẳn trên kẻ tấn công mô phỏng (47,2 → 35,9% Naive, 38,0 → 25,9% VPN, 19,1 → 8,5% Targeted), đúng cơ chế đánh đổi đã giải thích ở [`ml-rba-evaluation.md#chot-mo-hinh`](ml-rba-evaluation.md#chot-mo-hinh): bỏ nhóm hạ tầng/độ hiếm khỏi `chiem_tai_khoan` xoá "lối tắt nhận ra IP mượn", còn `bat_thuong` giữ đúng nhóm đó nên mạnh hơn trên ATO (vốn dùng nhà mạng hiếm của bộ dữ liệu).

### 7. Kết luận

1. Các mô hình học máy tốt hơn rõ rệt so với luật cố định trên dữ liệu này, ở cả ba họ tấn công, nhưng bằng ba bộ phát hiện khác nhau chứ không phải một mô hình duy nhất. Bộ chấm điểm tầng 2 của hệ thống khi đó gần như ngẫu nhiên (đây là kết quả trên bản xấp xỉ bằng đặc trưng RBA; các luật địa lý/giờ của dự án không thử được trên RBA).
2. Phát hiện bất thường không giám sát bắt được ATO thật, mô hình có giám sát thì không, kết quả ngược với kỳ vọng ban đầu ("huấn luyện trên kẻ tấn công mô phỏng sẽ tổng quát sang tấn công thật") và là lý do hybrid có cả hai.
3. Cá nhân hoá là điều kiện cần cho chống chiếm tài khoản, không cần cho IP tấn công hàng loạt.
4. Ngưỡng chọn trên tập tiền-test đứng vững qua trôi phân phối ở mức báo nhầm; recall thì suy giảm (IP tấn công 12,1% → 7,1%), cần theo dõi và huấn luyện lại định kỳ.
5. Khoảng trống chưa giải quyết: ATO ở tài khoản chưa có lịch sử (35% số ATO, 0% recall, vẫn 0% ở `hybrid_cp2`, mục "Tóm tắt vận hành"), và kẻ tấn công bắt chước hoàn hảo IP.
6. Bản chốt là một đánh đổi có chủ đích, đã triển khai: `hybrid_cp2` (mô hình vận hành thật từ khi chốt, xem "Tóm tắt vận hành" ở đầu tài liệu và [`ml-rba-evaluation.md#chot-mo-hinh`](ml-rba-evaluation.md#chot-mo-hinh)) đổi khả năng bắt kẻ tấn công mô phỏng (47,1/37,2/17,8% → 36,4/27,0/8,4%) lấy khả năng bắt ATO thật tốt hơn (26,3% → 36,8% ở FPR 1%, 2,6% → 7,9% ở FPR 0,1%) bằng cách bỏ nhóm đặc trưng hạ tầng IP/độ hiếm khỏi thành phần chiếm tài khoản; số trên kẻ tấn công mô phỏng mới sát thực tế hơn (không còn "nhận diện IP mượn" như một lối tắt), IP tấn công hàng loạt không đổi.

### 8. Giới hạn

- Dữ liệu tổng hợp ([`rba-data-card.md`](rba-data-card.md)): mọi con số là "trên bộ RBA tổng hợp", không phải "trên đăng nhập thật". Đặc biệt ATO thật của bộ dữ liệu có nhà mạng hiếm bất thường (nghi ngờ đặc điểm nhân tạo), có thể làm Isolation Forest lạc quan.
- Chỉ 38 ATO tương lai: khoảng tin cậy rộng (Isolation Forest 26-55%; `hybrid` 13-39%, `hybrid_cp2` 21-51% ở FPR 1%). Kết luận định tính (không giám sát > có giám sát trên ATO thật; mọi mô hình học > Tier 2) vững vì khoảng tin cậy không chồng; thứ hạng giữa Isolation Forest và hybrid (cả hai bản) thì không, hai khoảng luôn chồng nhau.
- Kẻ tấn công mô phỏng là chuẩn so sánh, không phải bảo đảm: hoà lẫn về hạ tầng, đăng nhập đúng nhịp của nạn nhân, Targeted biết trọn hồ sơ phiên. Mô hình học từ chính họ mô phỏng này nên có lợi thế; số tuyệt đối không suy ra được cho kẻ tấn công thật. Bộ mô phỏng đã qua kiểm định dấu vân tay (mục 5.2 của [`ml-rba-evaluation.md#khung-danh-gia`](ml-rba-evaluation.md#khung-danh-gia)) nhưng kiểm định chỉ bắt được lối tắt theo nhóm đặc trưng, không chứng minh không còn lối tắt nào.
- Kẻ tấn công bắt chước cả IP (proxy trên máy nạn nhân, đánh cắp phiên) nằm ngoài phạm vi và là giới hạn đã biết của chấm điểm theo thuộc tính đăng nhập.
- Kiểu tấn công mới đã đo ([`ml-rba-evaluation.md#kieu-tan-cong-moi`](ml-rba-evaluation.md#kieu-tan-cong-moi)): mô hình có giám sát không bắt được họ IP tấn công chưa thấy (0,0-1,1% ở 5/6 họ bắt được khi đã thấy; bộ phát hiện không nhãn cao nhất 10,1%). Không thể kết luận hệ thống phát hiện được tấn công mới; hệ thống cần huấn luyện lại khi có họ mới.
- Tài khoản mới: xem mục 4.

### Tái lập

```bash
cd backend
venv\Scripts\python.exe -m ml.rba.attackers                    # bộ mô phỏng test, ~10 phút, nên chạy nền
venv\Scripts\python.exe -m ml.rba.attackers --period trainval  # bộ huấn luyện/chọn mô hình, ~8 phút
venv\Scripts\python.exe -m ml.rba.audit                        # kiểm định dấu vân tay (test)
venv\Scripts\python.exe -m ml.rba.audit trainval               # ... và train, val
venv\Scripts\python.exe -m ml.rba.train                        # huấn luyện mọi mô hình, ~8 phút; ml/artifacts/rba/
venv\Scripts\python.exe -m ml.rba.report all --n-boot 300      # 13 mô hình × 11 bài, ~15 phút; ml/artifacts/rba_reports/
venv\Scripts\python.exe -m ml.rba.analysis gbm_attack_ip gbm_attacker_sim hybrid   # chuyển ngưỡng, hiệu chỉnh, gán công (bản trước)
venv\Scripts\python.exe -m ml.rba.summary                      # bảng ma trận mô hình × bài từ báo cáo đã lưu

# Mô hình vận hành thật: số "hybrid_cp2" trong tài liệu này, xem thêm phần "Chốt mô hình" (#chot-mo-hinh)
venv\Scripts\python.exe -m ml.rba.selection all                                   # chọn đặc trưng + huấn luyện hybrid_cp2, ml/artifacts/rba_cp2/
venv\Scripts\python.exe -m ml.rba.report gbm_attack_ip_cp2 gbm_attacker_sim_cp2 isolation_forest_cp2 hybrid_cp2 --n-boot 300
venv\Scripts\python.exe -m ml.rba.analysis hybrid_cp2                             # chuyển ngưỡng + gán công cho hybrid_cp2
```

<a id="bang-day-du"></a>

## Phần 3. So sánh mô hình trên bộ RBA: bảng đầy đủ
Sinh bằng `cd backend && venv\Scripts\python.exe -m ml.rba.report all --n-boot 300` ngày 21/09/2026: 13 mô hình × 11 bài. Mỗi ô là `giá trị [khoảng tin cậy 95%]`.
> Cập nhật khi chốt mô hình (26/09/2026): bảng này là của 13 mô hình bản trước. Bản chốt (`hybrid_cp2` và ba thành phần `_cp2`) được so với bản trước trên các bài chính ở [`ml-rba-evaluation.md#chot-mo-hinh`](ml-rba-evaluation.md#chot-mo-hinh) mục 5; báo cáo đầy đủ của chúng: `python -m ml.rba.report gbm_attack_ip_cp2 gbm_attacker_sim_cp2 isolation_forest_cp2 hybrid_cp2`.

Cách đọc, định nghĩa các bài và chỉ số: [`ml-rba-evaluation.md#khung-danh-gia`](ml-rba-evaluation.md#khung-danh-gia). Diễn giải và kết luận: [`ml-rba-evaluation.md#ket-qua`](ml-rba-evaluation.md#ket-qua). Mô hình: [`model-card-rba.md`](model-card-rba.md).
Dữ liệu là tổng hợp ([`rba-data-card.md`](rba-data-card.md)); ATO tương lai chỉ có 38 ca nên khoảng tin cậy rộng.

- Mọi chỉ số dùng trọng số dân số (`pop_weight`); bảng này thay thế bảng của lần đánh giá đầu, vốn dùng trọng số mẫu và bộ mô phỏng kẻ tấn công còn "dấu vân tay", xem "Đính chính" trong [`ml-rba-evaluation.md#ket-qua`](ml-rba-evaluation.md#ket-qua).
- Các bài `attack_ip/val` và `attacker_val/*` được dùng để chọn mô hình (dừng sớm, chọn ρ, chọn thành phần) nên không phải kết quả; kết quả báo cáo là `attack_ip/test`, `attack_ip/late`, `ato/future`, `ato/all`, `attacker/*`.
- Mô hình `gbm_*`, `knn_distance`, `autoencoder`, `hybrid` học từ `train` và không bao giờ thấy 141 ca ATO thật; `random`, `tier2_current`, `freeman_*` không học.
- Bài `attacker/*` chỉ so với đăng nhập hợp lệ của tài khoản đã có lịch sử; `gbm_attacker_sim` và `hybrid` được huấn luyện trên họ mô phỏng này (nạn nhân, giai đoạn và kẻ tấn công khác bộ đánh giá) nên có lợi thế so với các mô hình khác trên các bài này.

##### `attack_ip/val` (1,996 dương tính / 197,118 âm tính)

| Mô hình | ROC-AUC | PR-AUC | Recall@FPR 1% | Xác thực lại @TPR 90% | Xác thực lại @TPR 99% |
|---|---|---|---|---|---|
| `autoencoder` | 0.539 [0.523-0.557] | 0.089 [0.079-0.099] | 0.9% [0.5%-1.5%] | 81.5% [79.5%-82.9%] | 93.3% [92.1%-94.7%] |
| `freeman_all` | 0.484 [0.468-0.499] | 0.092 [0.083-0.101] | 0.3% [0.1%-0.6%] | 92.5% [90.9%-93.7%] | 98.9% [97.2%-99.3%] |
| `freeman_no_ip` | 0.434 [0.419-0.449] | 0.085 [0.077-0.094] | 0.3% [0.1%-0.6%] | 94.1% [93.3%-94.9%] | 98.7% [98.0%-99.1%] |
| `gbm_attack_ip` | 0.925 [0.917-0.933] | 0.547 [0.503-0.591] | 19.6% [15.8%-24.3%] | 15.7% [13.2%-17.2%] | 64.8% [58.7%-68.7%] |
| `gbm_attacker_sim` | 0.696 [0.676-0.714] | 0.218 [0.192-0.245] | 4.8% [3.5%-6.2%] | 69.7% [68.7%-71.1%] | 86.7% [81.5%-94.8%] |
| `gbm_combined` | 0.897 [0.886-0.908] | 0.470 [0.427-0.519] | 17.0% [13.1%-21.5%] | 23.0% [19.9%-25.3%] | 78.3% [68.1%-84.0%] |
| `gbm_combined_global` | 0.923 [0.913-0.932] | 0.540 [0.498-0.584] | 19.5% [15.6%-24.0%] | 15.1% [13.1%-17.7%] | 72.9% [55.4%-92.4%] |
| `hybrid` | 0.867 [0.854-0.879] | 0.402 [0.357-0.452] | 15.5% [11.7%-20.0%] | 28.2% [26.0%-32.2%] | 77.8% [65.5%-87.3%] |
| `isolation_forest` | 0.650 [0.637-0.665] | 0.115 [0.104-0.131] | 1.3% [0.6%-1.9%] | 63.9% [62.3%-65.2%] | 86.7% [74.4%-92.4%] |
| `knn_distance` | 0.506 [0.487-0.532] | 0.086 [0.077-0.099] | 1.7% [1.1%-2.5%] | 84.5% [83.7%-85.6%] | 91.6% [90.8%-92.7%] |
| `random` | 0.493 [0.478-0.507] | 0.081 [0.073-0.090] | 0.9% [0.5%-1.4%] | 89.4% [88.1%-91.1%] | 99.1% [98.7%-99.5%] |
| `rules_tuned` | 0.877 [0.863-0.887] | 0.315 [0.280-0.349] | 3.0% [2.1%-3.8%] | 21.9% [17.5%-26.4%] | 85.9% [78.1%-92.0%] |
| `tier2_current` | 0.502 [0.498-0.505] | 0.084 [0.077-0.093] | 0.2% [0.1%-0.5%] | 100.0% [100.0%-100.0%] | 100.0% [100.0%-100.0%] |

##### `attack_ip/test` (5,709 dương tính / 604,341 âm tính)

| Mô hình | ROC-AUC | PR-AUC | Recall@FPR 1% | Xác thực lại @TPR 90% | Xác thực lại @TPR 99% |
|---|---|---|---|---|---|
| `autoencoder` | 0.557 [0.545-0.569] | 0.086 [0.077-0.097] | 0.5% [0.3%-0.7%] | 80.6% [79.4%-81.8%] | 95.4% [94.5%-97.0%] |
| `freeman_all` | 0.480 [0.471-0.490] | 0.084 [0.075-0.095] | 0.3% [0.2%-0.5%] | 91.6% [90.7%-92.4%] | 99.1% [98.6%-99.5%] |
| `freeman_no_ip` | 0.422 [0.413-0.432] | 0.076 [0.068-0.086] | 0.3% [0.1%-0.5%] | 94.1% [93.5%-94.5%] | 99.2% [98.9%-99.4%] |
| `gbm_attack_ip` | 0.905 [0.898-0.913] | 0.441 [0.394-0.486] | 15.0% [11.0%-19.8%] | 17.7% [15.6%-19.1%] | 63.4% [60.7%-68.7%] |
| `gbm_attacker_sim` | 0.676 [0.665-0.686] | 0.179 [0.157-0.204] | 4.0% [3.4%-4.7%] | 69.5% [68.8%-70.1%] | 91.0% [86.4%-93.9%] |
| `gbm_combined` | 0.862 [0.850-0.872] | 0.338 [0.290-0.384] | 13.2% [9.5%-17.7%] | 24.2% [21.1%-26.4%] | 78.9% [73.4%-81.8%] |
| `gbm_combined_global` | 0.900 [0.892-0.908] | 0.431 [0.385-0.474] | 14.5% [10.8%-18.8%] | 18.1% [15.2%-20.0%] | 85.0% [72.1%-93.8%] |
| `hybrid` | 0.822 [0.810-0.833] | 0.276 [0.235-0.321] | 12.3% [8.9%-16.5%] | 31.1% [28.5%-33.9%] | 81.3% [73.3%-84.8%] |
| `isolation_forest` | 0.685 [0.674-0.698] | 0.121 [0.106-0.136] | 0.7% [0.5%-1.0%] | 60.6% [59.1%-61.6%] | 87.8% [83.1%-90.8%] |
| `knn_distance` | 0.522 [0.502-0.548] | 0.083 [0.072-0.094] | 1.0% [0.5%-1.5%] | 85.5% [84.8%-86.3%] | 93.7% [92.9%-94.5%] |
| `random` | 0.496 [0.490-0.503] | 0.077 [0.069-0.087] | 0.8% [0.6%-1.1%] | 89.1% [88.2%-90.1%] | 98.9% [98.6%-99.3%] |
| `rules_tuned` | 0.861 [0.851-0.873] | 0.280 [0.248-0.317] | 3.9% [3.4%-4.4%] | 25.4% [21.1%-28.4%] | 89.4% [87.5%-93.9%] |
| `tier2_current` | 0.501 [0.499-0.503] | 0.079 [0.071-0.089] | 0.2% [0.1%-0.4%] | 100.0% [100.0%-100.0%] | 100.0% [100.0%-100.0%] |

##### `attack_ip/late` (7,137 dương tính / 536,865 âm tính)

| Mô hình | ROC-AUC | PR-AUC | Recall@FPR 1% | Xác thực lại @TPR 90% | Xác thực lại @TPR 99% |
|---|---|---|---|---|---|
| `autoencoder` | 0.540 [0.527-0.558] | 0.129 [0.103-0.165] | 1.9% [0.4%-4.7%] | 80.3% [79.3%-81.2%] | 93.3% [92.4%-94.0%] |
| `freeman_all` | 0.496 [0.488-0.506] | 0.120 [0.108-0.135] | 0.2% [0.1%-0.4%] | 89.9% [88.7%-90.8%] | 98.3% [97.3%-98.8%] |
| `freeman_no_ip` | 0.438 [0.430-0.447] | 0.110 [0.098-0.124] | 0.2% [0.1%-0.4%] | 93.1% [92.4%-93.6%] | 98.6% [98.1%-98.9%] |
| `gbm_attack_ip` | 0.885 [0.877-0.895] | 0.439 [0.397-0.482] | 11.1% [8.3%-14.8%] | 23.3% [22.1%-25.4%] | 61.3% [56.2%-67.6%] |
| `gbm_attacker_sim` | 0.685 [0.674-0.698] | 0.218 [0.195-0.246] | 3.3% [2.7%-3.9%] | 69.8% [69.3%-70.3%] | 88.8% [85.2%-91.7%] |
| `gbm_combined` | 0.816 [0.802-0.831] | 0.307 [0.276-0.344] | 9.4% [6.8%-12.8%] | 36.1% [34.0%-37.4%] | 75.0% [70.2%-78.9%] |
| `gbm_combined_global` | 0.873 [0.864-0.884] | 0.403 [0.364-0.448] | 9.8% [7.3%-13.0%] | 25.0% [23.0%-26.6%] | 76.2% [70.1%-85.5%] |
| `hybrid` | 0.794 [0.782-0.808] | 0.276 [0.244-0.310] | 7.3% [5.1%-10.3%] | 39.0% [37.7%-40.5%] | 78.8% [72.1%-83.8%] |
| `isolation_forest` | 0.695 [0.684-0.707] | 0.176 [0.150-0.215] | 2.2% [0.6%-5.0%] | 57.4% [56.3%-59.2%] | 84.4% [78.2%-89.2%] |
| `knn_distance` | 0.506 [0.488-0.531] | 0.123 [0.098-0.162] | 2.3% [0.6%-5.2%] | 86.7% [85.7%-87.4%] | 94.2% [93.8%-94.6%] |
| `random` | 0.499 [0.492-0.506] | 0.109 [0.097-0.122] | 0.9% [0.7%-1.2%] | 90.3% [89.5%-91.2%] | 99.0% [98.9%-99.3%] |
| `rules_tuned` | 0.843 [0.834-0.851] | 0.308 [0.277-0.341] | 1.6% [1.2%-2.0%] | 26.3% [24.7%-29.9%] | 82.6% [76.1%-88.2%] |
| `tier2_current` | 0.504 [0.502-0.507] | 0.110 [0.099-0.122] | 0.5% [0.3%-0.7%] | 100.0% [100.0%-100.0%] | 100.0% [100.0%-100.0%] |

##### `ato/future` (38 dương tính / 477,017 âm tính)

| Mô hình | ROC-AUC | PR-AUC | Recall@FPR 1% | Xác thực lại @TPR 90% | Xác thực lại @TPR 99% |
|---|---|---|---|---|---|
| `autoencoder` | 0.863 [0.794-0.917] | 0.000 [0.000-0.000] | 13.2% [2.6%-25.1%] | 50.9% [17.6%-60.1%] | 70.6% [50.9%-70.6%] |
| `freeman_all` | 0.759 [0.657-0.834] | 0.000 [0.000-0.000] | 15.8% [6.5%-28.9%] | 74.1% [39.8%-87.1%] | 87.1% [74.1%-87.1%] |
| `freeman_no_ip` | 0.709 [0.584-0.805] | 0.000 [0.000-0.000] | 15.8% [6.5%-28.9%] | 92.3% [45.8%-98.7%] | 98.7% [92.3%-98.7%] |
| `gbm_attack_ip` | 0.844 [0.805-0.873] | 0.000 [0.000-0.000] | 0.0% [0.0%-0.0%] | 24.5% [17.0%-24.6%] | 83.5% [24.5%-83.5%] |
| `gbm_attacker_sim` | 0.724 [0.682-0.760] | 0.000 [0.000-0.000] | 0.0% [0.0%-0.0%] | 49.2% [35.7%-55.8%] | 59.7% [49.2%-59.7%] |
| `gbm_combined` | 0.850 [0.792-0.903] | 0.000 [0.000-0.000] | 7.9% [0.0%-17.2%] | 39.8% [24.2%-42.5%] | 88.0% [39.8%-88.0%] |
| `gbm_combined_global` | 0.817 [0.792-0.833] | 0.000 [0.000-0.000] | 0.0% [0.0%-0.0%] | 20.2% [18.1%-21.8%] | 64.1% [20.2%-64.1%] |
| `hybrid` | 0.923 [0.874-0.960] | 0.000 [0.000-0.001] | 26.3% [13.2%-39.5%] | 25.0% [11.1%-45.3%] | 68.5% [25.0%-68.5%] |
| `isolation_forest` | 0.953 [0.927-0.974] | 0.000 [0.000-0.001] | 42.1% [26.3%-55.3%] | 17.5% [6.2%-23.5%] | 38.5% [17.5%-38.5%] |
| `knn_distance` | 0.892 [0.830-0.941] | 0.000 [0.000-0.000] | 18.4% [7.9%-31.6%] | 45.1% [8.1%-51.7%] | 52.1% [44.5%-52.1%] |
| `random` | 0.471 [0.384-0.566] | 0.000 [0.000-0.000] | 0.0% [0.0%-0.0%] | 89.8% [78.9%-93.9%] | 96.2% [89.8%-96.2%] |
| `rules_tuned` | 0.735 [0.689-0.776] | 0.000 [0.000-0.000] | 0.0% [0.0%-0.0%] | 47.1% [44.0%-47.1%] | 47.1% [47.1%-47.1%] |
| `tier2_current` | 0.532 [0.506-0.571] | 0.000 [0.000-0.000] | 0.0% [0.0%-0.0%] | 100.0% [100.0%-100.0%] | 100.0% [100.0%-100.0%] |

##### `ato/all` (130 dương tính / 1,492,388 âm tính)

| Mô hình | ROC-AUC | PR-AUC | Recall@FPR 1% | Xác thực lại @TPR 90% | Xác thực lại @TPR 99% |
|---|---|---|---|---|---|
| `autoencoder` | 0.806 [0.766-0.842] | 0.000 [0.000-0.000] | 17.7% [11.6%-23.3%] | 56.1% [48.0%-60.1%] | 74.8% [64.7%-76.6%] |
| `freeman_all` | 0.775 [0.729-0.813] | 0.000 [0.000-0.000] | 15.4% [9.2%-21.4%] | 62.2% [41.8%-73.4%] | 98.6% [77.6%-99.8%] |
| `freeman_no_ip` | 0.729 [0.675-0.776] | 0.000 [0.000-0.000] | 13.8% [7.8%-19.8%] | 80.5% [46.7%-90.2%] | 98.7% [93.6%-99.7%] |
| `gbm_attack_ip` | 0.823 [0.797-0.843] | 0.000 [0.000-0.000] | 0.0% [0.0%-0.0%] | 21.1% [18.3%-26.9%] | 76.7% [60.5%-83.9%] |
| `gbm_attacker_sim` | 0.697 [0.673-0.724] | 0.000 [0.000-0.000] | 0.0% [0.0%-0.0%] | 51.4% [44.0%-54.9%] | 66.8% [57.1%-94.0%] |
| `gbm_combined` | 0.798 [0.767-0.825] | 0.000 [0.000-0.000] | 8.5% [4.5%-12.9%] | 37.3% [36.3%-38.6%] | 85.9% [38.9%-95.5%] |
| `gbm_combined_global` | 0.791 [0.756-0.815] | 0.000 [0.000-0.000] | 0.0% [0.0%-0.0%] | 19.7% [18.9%-34.6%] | 99.6% [54.7%-99.7%] |
| `hybrid` | 0.892 [0.864-0.917] | 0.000 [0.000-0.000] | 23.8% [16.3%-31.5%] | 26.8% [17.5%-36.3%] | 72.1% [40.9%-96.7%] |
| `isolation_forest` | 0.944 [0.922-0.964] | 0.001 [0.000-0.001] | 43.1% [34.0%-51.2%] | 12.6% [6.1%-21.8%] | 67.1% [33.3%-74.9%] |
| `knn_distance` | 0.856 [0.820-0.888] | 0.000 [0.000-0.000] | 20.8% [14.6%-26.6%] | 46.9% [41.4%-49.6%] | 54.7% [49.9%-71.6%] |
| `random` | 0.460 [0.408-0.509] | 0.000 [0.000-0.000] | 1.5% [0.0%-3.9%] | 90.0% [87.7%-93.8%] | 98.6% [95.6%-99.8%] |
| `rules_tuned` | 0.717 [0.692-0.740] | 0.000 [0.000-0.000] | 0.0% [0.0%-0.0%] | 45.7% [42.9%-48.6%] | 61.5% [48.6%-67.5%] |
| `tier2_current` | 0.532 [0.512-0.552] | 0.000 [0.000-0.000] | 0.0% [0.0%-0.0%] | 100.0% [100.0%-100.0%] | 100.0% [100.0%-100.0%] |

##### `attacker/naive` (2,000 dương tính / 433,430 âm tính)

| Mô hình | ROC-AUC | PR-AUC | Recall@FPR 1% | Xác thực lại @TPR 90% | Xác thực lại @TPR 99% |
|---|---|---|---|---|---|
| `autoencoder` | 0.739 [0.727-0.751] | 0.005 [0.004-0.005] | 11.4% [10.1%-12.8%] | 67.1% [64.9%-70.8%] | 96.8% [94.6%-97.9%] |
| `freeman_all` | 0.933 [0.930-0.938] | 0.057 [0.048-0.067] | 35.0% [32.9%-37.1%] | 20.1% [18.5%-21.1%] | 39.4% [36.1%-41.5%] |
| `freeman_no_ip` | 0.902 [0.897-0.909] | 0.052 [0.043-0.062] | 32.4% [30.3%-34.5%] | 28.5% [26.0%-30.3%] | 62.5% [58.0%-64.8%] |
| `gbm_attack_ip` | 0.426 [0.414-0.437] | 0.001 [0.001-0.001] | 1.1% [0.7%-1.5%] | 97.8% [97.8%-97.8%] | 100.0% [100.0%-100.0%] |
| `gbm_attacker_sim` | 0.968 [0.965-0.970] | 0.254 [0.235-0.272] | 59.1% [57.2%-61.4%] | 9.7% [8.6%-11.4%] | 32.8% [29.2%-34.5%] |
| `gbm_combined` | 0.944 [0.940-0.949] | 0.149 [0.133-0.164] | 49.1% [47.1%-51.2%] | 19.4% [17.0%-21.2%] | 45.8% [43.6%-49.4%] |
| `gbm_combined_global` | 0.512 [0.501-0.525] | 0.001 [0.001-0.001] | 0.8% [0.4%-1.2%] | 89.2% [87.1%-90.1%] | 98.0% [98.0%-98.6%] |
| `hybrid` | 0.934 [0.928-0.939] | 0.144 [0.127-0.159] | 47.1% [45.2%-49.3%] | 21.4% [18.8%-24.9%] | 60.0% [55.1%-64.6%] |
| `isolation_forest` | 0.764 [0.754-0.775] | 0.005 [0.004-0.005] | 11.8% [10.3%-13.2%] | 62.8% [59.8%-65.1%] | 93.2% [90.8%-94.2%] |
| `knn_distance` | 0.784 [0.773-0.794] | 0.005 [0.005-0.006] | 14.2% [12.7%-15.6%] | 59.4% [56.5%-62.2%] | 94.8% [92.4%-96.1%] |
| `random` | 0.490 [0.476-0.503] | 0.001 [0.001-0.001] | 1.1% [0.6%-1.5%] | 91.1% [89.4%-92.3%] | 99.1% [98.6%-99.6%] |
| `rules_tuned` | 0.550 [0.538-0.561] | 0.009 [0.006-0.012] | 5.4% [4.4%-6.4%] | 87.6% [86.6%-92.8%] | 99.0% [98.3%-99.6%] |
| `tier2_current` | 0.554 [0.547-0.561] | 0.002 [0.002-0.002] | 1.1% [0.7%-1.6%] | 100.0% [100.0%-100.0%] | 100.0% [100.0%-100.0%] |

##### `attacker/vpn` (1,995 dương tính / 433,430 âm tính)

| Mô hình | ROC-AUC | PR-AUC | Recall@FPR 1% | Xác thực lại @TPR 90% | Xác thực lại @TPR 99% |
|---|---|---|---|---|---|
| `autoencoder` | 0.695 [0.684-0.706] | 0.002 [0.002-0.002] | 4.4% [3.3%-5.2%] | 72.8% [69.7%-76.0%] | 96.9% [95.5%-98.2%] |
| `freeman_all` | 0.906 [0.901-0.911] | 0.028 [0.022-0.035] | 26.5% [24.6%-28.6%] | 26.6% [25.5%-27.5%] | 40.6% [38.2%-42.6%] |
| `freeman_no_ip` | 0.860 [0.852-0.867] | 0.021 [0.017-0.027] | 22.0% [20.2%-24.1%] | 40.4% [38.6%-42.3%] | 65.0% [61.6%-67.6%] |
| `gbm_attack_ip` | 0.415 [0.402-0.429] | 0.001 [0.001-0.001] | 1.1% [0.6%-1.4%] | 97.8% [97.8%-97.8%] | 100.0% [100.0%-100.0%] |
| `gbm_attacker_sim` | 0.958 [0.954-0.962] | 0.120 [0.106-0.136] | 50.9% [48.8%-53.2%] | 13.4% [12.0%-14.4%] | 35.3% [30.6%-37.9%] |
| `gbm_combined` | 0.932 [0.928-0.937] | 0.069 [0.060-0.081] | 39.1% [37.1%-41.3%] | 21.7% [19.7%-23.7%] | 45.9% [44.1%-47.2%] |
| `gbm_combined_global` | 0.525 [0.511-0.538] | 0.001 [0.001-0.001] | 0.6% [0.3%-0.9%] | 87.3% [85.8%-89.2%] | 98.8% [98.0%-99.4%] |
| `hybrid` | 0.919 [0.913-0.925] | 0.049 [0.043-0.056] | 37.2% [35.1%-39.3%] | 27.1% [23.7%-28.8%] | 60.0% [53.2%-69.0%] |
| `isolation_forest` | 0.739 [0.729-0.750] | 0.003 [0.002-0.003] | 6.0% [4.8%-6.9%] | 61.7% [59.1%-63.5%] | 92.5% [90.1%-96.2%] |
| `knn_distance` | 0.756 [0.744-0.766] | 0.004 [0.003-0.004] | 8.2% [6.8%-9.3%] | 65.7% [62.4%-69.0%] | 93.9% [92.1%-97.0%] |
| `random` | 0.501 [0.487-0.514] | 0.001 [0.001-0.001] | 0.9% [0.5%-1.3%] | 90.3% [89.1%-91.9%] | 98.9% [98.3%-99.2%] |
| `rules_tuned` | 0.506 [0.494-0.519] | 0.001 [0.001-0.001] | 0.1% [0.0%-0.2%] | 92.8% [92.6%-93.7%] | 99.6% [99.1%-99.6%] |
| `tier2_current` | 0.501 [0.499-0.504] | 0.001 [0.001-0.001] | 1.2% [0.7%-1.6%] | 100.0% [100.0%-100.0%] | 100.0% [100.0%-100.0%] |

##### `attacker/targeted` (1,916 dương tính / 433,430 âm tính)

| Mô hình | ROC-AUC | PR-AUC | Recall@FPR 1% | Xác thực lại @TPR 90% | Xác thực lại @TPR 99% |
|---|---|---|---|---|---|
| `autoencoder` | 0.564 [0.552-0.578] | 0.001 [0.001-0.001] | 1.2% [0.7%-1.7%] | 84.5% [82.5%-86.6%] | 99.2% [98.1%-99.5%] |
| `freeman_all` | 0.665 [0.655-0.675] | 0.001 [0.001-0.001] | 1.5% [1.0%-2.0%] | 62.5% [60.4%-64.5%] | 83.8% [81.6%-87.3%] |
| `freeman_no_ip` | 0.496 [0.483-0.510] | 0.001 [0.001-0.001] | 0.8% [0.4%-1.2%] | 88.1% [86.2%-89.4%] | 97.5% [96.9%-97.9%] |
| `gbm_attack_ip` | 0.406 [0.394-0.418] | 0.001 [0.001-0.001] | 0.7% [0.4%-1.2%] | 97.8% [87.9%-97.8%] | 100.0% [100.0%-100.0%] |
| `gbm_attacker_sim` | 0.907 [0.901-0.912] | 0.024 [0.020-0.029] | 28.5% [26.4%-30.5%] | 28.3% [25.9%-30.3%] | 43.8% [42.7%-46.2%] |
| `gbm_combined` | 0.859 [0.852-0.866] | 0.008 [0.007-0.009] | 16.6% [14.8%-18.1%] | 37.7% [36.1%-39.5%] | 54.7% [53.5%-67.9%] |
| `gbm_combined_global` | 0.501 [0.488-0.513] | 0.001 [0.001-0.001] | 0.7% [0.4%-1.0%] | 90.1% [89.2%-91.0%] | 99.4% [98.5%-99.4%] |
| `hybrid` | 0.835 [0.826-0.842] | 0.010 [0.008-0.012] | 17.8% [15.9%-19.6%] | 46.8% [44.6%-49.0%] | 77.6% [71.5%-81.7%] |
| `isolation_forest` | 0.541 [0.529-0.553] | 0.001 [0.001-0.001] | 0.5% [0.2%-0.7%] | 83.5% [81.6%-85.4%] | 96.9% [95.8%-97.3%] |
| `knn_distance` | 0.637 [0.624-0.651] | 0.001 [0.001-0.001] | 0.9% [0.5%-1.4%] | 79.2% [77.3%-81.4%] | 98.1% [97.0%-98.7%] |
| `random` | 0.508 [0.494-0.520] | 0.001 [0.001-0.001] | 0.9% [0.5%-1.4%] | 89.5% [88.0%-90.9%] | 99.0% [98.6%-99.4%] |
| `rules_tuned` | 0.525 [0.513-0.536] | 0.001 [0.001-0.001] | 0.5% [0.2%-0.9%] | 76.6% [75.4%-85.1%] | 98.1% [97.3%-99.1%] |
| `tier2_current` | 0.503 [0.500-0.506] | 0.001 [0.001-0.001] | 1.6% [1.0%-2.1%] | 100.0% [100.0%-100.0%] | 100.0% [100.0%-100.0%] |

##### `attacker_val/naive` (1,500 dương tính / 138,760 âm tính)

| Mô hình | ROC-AUC | PR-AUC | Recall@FPR 1% | Xác thực lại @TPR 90% | Xác thực lại @TPR 99% |
|---|---|---|---|---|---|
| `autoencoder` | 0.746 [0.733-0.758] | 0.012 [0.010-0.014] | 13.2% [11.6%-15.0%] | 68.6% [64.8%-72.4%] | 95.8% [92.6%-97.6%] |
| `freeman_all` | 0.929 [0.924-0.934] | 0.081 [0.068-0.098] | 31.1% [28.5%-33.6%] | 20.2% [18.2%-21.6%] | 37.2% [35.2%-41.1%] |
| `freeman_no_ip` | 0.899 [0.891-0.906] | 0.071 [0.059-0.087] | 28.7% [26.3%-31.3%] | 29.3% [26.5%-32.0%] | 59.6% [57.0%-62.3%] |
| `gbm_attack_ip` | 0.459 [0.447-0.473] | 0.002 [0.002-0.002] | 0.9% [0.5%-1.4%] | 92.4% [89.9%-100.0%] | 100.0% [100.0%-100.0%] |
| `gbm_attacker_sim` | 0.967 [0.964-0.970] | 0.333 [0.310-0.355] | 56.5% [54.2%-58.9%] | 10.1% [9.0%-11.1%] | 30.1% [27.5%-34.9%] |
| `gbm_combined` | 0.939 [0.934-0.944] | 0.221 [0.203-0.244] | 44.2% [41.7%-46.7%] | 19.0% [16.4%-21.6%] | 44.7% [42.9%-49.8%] |
| `gbm_combined_global` | 0.524 [0.510-0.536] | 0.002 [0.002-0.002] | 0.6% [0.3%-1.0%] | 89.6% [86.1%-89.6%] | 99.3% [99.3%-99.3%] |
| `hybrid` | 0.930 [0.924-0.936] | 0.254 [0.233-0.274] | 45.9% [43.6%-48.4%] | 21.4% [19.5%-24.0%] | 57.3% [52.8%-67.7%] |
| `isolation_forest` | 0.762 [0.750-0.773] | 0.010 [0.009-0.012] | 10.9% [9.3%-12.3%] | 61.0% [57.4%-65.1%] | 88.6% [85.8%-91.1%] |
| `knn_distance` | 0.782 [0.770-0.793] | 0.012 [0.011-0.014] | 13.7% [12.0%-15.6%] | 63.0% [59.5%-65.4%] | 90.4% [87.2%-94.1%] |
| `random` | 0.504 [0.491-0.519] | 0.002 [0.002-0.002] | 1.1% [0.7%-1.7%] | 89.3% [87.9%-90.5%] | 99.1% [98.5%-99.3%] |
| `rules_tuned` | 0.540 [0.525-0.552] | 0.024 [0.017-0.032] | 4.9% [3.8%-5.9%] | 90.6% [88.0%-93.8%] | 98.8% [98.8%-99.4%] |
| `tier2_current` | 0.544 [0.537-0.553] | 0.006 [0.004-0.009] | 1.1% [0.7%-1.6%] | 100.0% [100.0%-100.0%] | 100.0% [100.0%-100.0%] |

##### `attacker_val/vpn` (1,491 dương tính / 138,760 âm tính)

| Mô hình | ROC-AUC | PR-AUC | Recall@FPR 1% | Xác thực lại @TPR 90% | Xác thực lại @TPR 99% |
|---|---|---|---|---|---|
| `autoencoder` | 0.694 [0.683-0.707] | 0.006 [0.005-0.008] | 4.6% [3.5%-5.6%] | 71.8% [69.1%-74.9%] | 96.6% [94.9%-98.1%] |
| `freeman_all` | 0.899 [0.893-0.905] | 0.040 [0.033-0.049] | 22.2% [19.8%-24.5%] | 27.4% [25.8%-28.3%] | 42.9% [39.1%-44.7%] |
| `freeman_no_ip` | 0.852 [0.844-0.861] | 0.030 [0.024-0.037] | 18.8% [16.6%-21.0%] | 40.3% [38.0%-43.6%] | 66.9% [62.6%-68.7%] |
| `gbm_attack_ip` | 0.441 [0.429-0.454] | 0.002 [0.002-0.002] | 0.7% [0.3%-1.1%] | 92.4% [92.4%-100.0%] | 100.0% [100.0%-100.0%] |
| `gbm_attacker_sim` | 0.953 [0.949-0.957] | 0.181 [0.160-0.200] | 46.7% [44.1%-48.8%] | 14.6% [13.5%-16.6%] | 34.5% [32.2%-40.6%] |
| `gbm_combined` | 0.921 [0.915-0.927] | 0.097 [0.083-0.111] | 32.5% [29.7%-34.6%] | 23.6% [21.8%-26.7%] | 48.8% [44.1%-51.2%] |
| `gbm_combined_global` | 0.522 [0.509-0.535] | 0.002 [0.002-0.002] | 0.6% [0.3%-1.0%] | 86.7% [84.1%-89.6%] | 98.0% [97.7%-99.3%] |
| `hybrid` | 0.908 [0.901-0.916] | 0.105 [0.090-0.121] | 33.9% [31.4%-36.2%] | 29.5% [26.5%-31.6%] | 63.5% [57.0%-64.7%] |
| `isolation_forest` | 0.729 [0.716-0.741] | 0.006 [0.005-0.006] | 4.9% [3.7%-6.1%] | 64.4% [61.7%-67.5%] | 92.8% [89.5%-94.4%] |
| `knn_distance` | 0.749 [0.736-0.761] | 0.007 [0.007-0.008] | 7.4% [6.0%-8.7%] | 64.8% [61.3%-69.0%] | 97.2% [93.7%-98.2%] |
| `random` | 0.502 [0.487-0.516] | 0.002 [0.002-0.002] | 1.3% [0.7%-1.8%] | 88.5% [87.0%-89.6%] | 99.2% [98.5%-99.4%] |
| `rules_tuned` | 0.502 [0.488-0.517] | 0.002 [0.002-0.002] | 0.2% [0.0%-0.4%] | 91.8% [90.6%-93.8%] | 98.8% [97.8%-99.4%] |
| `tier2_current` | 0.500 [0.498-0.503] | 0.002 [0.002-0.002] | 0.9% [0.5%-1.4%] | 100.0% [100.0%-100.0%] | 100.0% [100.0%-100.0%] |

##### `attacker_val/targeted` (1,432 dương tính / 138,760 âm tính)

| Mô hình | ROC-AUC | PR-AUC | Recall@FPR 1% | Xác thực lại @TPR 90% | Xác thực lại @TPR 99% |
|---|---|---|---|---|---|
| `autoencoder` | 0.573 [0.558-0.589] | 0.002 [0.002-0.003] | 0.9% [0.4%-1.5%] | 85.9% [83.7%-87.1%] | 98.8% [98.1%-99.3%] |
| `freeman_all` | 0.665 [0.653-0.677] | 0.003 [0.003-0.003] | 2.2% [1.5%-3.0%] | 64.8% [62.6%-67.0%] | 86.5% [82.5%-90.8%] |
| `freeman_no_ip` | 0.509 [0.492-0.525] | 0.002 [0.002-0.002] | 1.7% [1.1%-2.4%] | 87.6% [85.9%-89.3%] | 98.0% [97.2%-98.5%] |
| `gbm_attack_ip` | 0.432 [0.418-0.446] | 0.002 [0.002-0.002] | 1.2% [0.7%-1.7%] | 92.4% [92.4%-92.4%] | 100.0% [100.0%-100.0%] |
| `gbm_attacker_sim` | 0.904 [0.899-0.910] | 0.052 [0.044-0.062] | 29.5% [27.2%-32.2%] | 28.1% [26.2%-29.4%] | 46.3% [44.2%-48.8%] |
| `gbm_combined` | 0.853 [0.845-0.862] | 0.018 [0.015-0.021] | 14.2% [12.5%-16.1%] | 38.4% [36.7%-40.5%] | 56.3% [55.0%-57.9%] |
| `gbm_combined_global` | 0.516 [0.501-0.531] | 0.002 [0.002-0.002] | 1.0% [0.6%-1.5%] | 87.1% [84.2%-89.6%] | 99.3% [99.3%-99.3%] |
| `hybrid` | 0.831 [0.822-0.841] | 0.024 [0.020-0.030] | 17.3% [15.3%-19.5%] | 46.7% [44.1%-49.6%] | 76.1% [70.5%-79.5%] |
| `isolation_forest` | 0.550 [0.536-0.565] | 0.002 [0.002-0.002] | 0.8% [0.3%-1.2%] | 85.3% [81.7%-87.0%] | 97.3% [96.6%-98.0%] |
| `knn_distance` | 0.642 [0.628-0.658] | 0.003 [0.003-0.003] | 1.3% [0.8%-1.9%] | 79.9% [77.5%-83.0%] | 97.3% [95.5%-98.8%] |
| `random` | 0.500 [0.484-0.516] | 0.002 [0.002-0.002] | 1.5% [0.9%-2.2%] | 90.8% [89.1%-92.2%] | 99.0% [98.5%-99.3%] |
| `rules_tuned` | 0.526 [0.513-0.540] | 0.002 [0.002-0.002] | 0.5% [0.2%-0.9%] | 83.8% [75.1%-85.7%] | 97.8% [97.7%-98.8%] |
| `tier2_current` | 0.499 [0.497-0.502] | 0.002 [0.002-0.002] | 0.9% [0.5%-1.5%] | 100.0% [100.0%-100.0%] | 100.0% [100.0%-100.0%] |

<a id="kieu-tan-cong-moi"></a>

## Phần 4. Kiểm chứng "kiểu tấn công mới", ablation và phân tích lỗi
Trả lời ba câu hỏi bằng thí nghiệm, không bằng lập luận: (1) mô hình có bắt được kiểu tấn công chưa từng thấy không? (2) sức mạnh của nó có đến từ một đường tắt không? (3) nó sai ở đâu? Khung đo và cách đọc: [`ml-rba-evaluation.md#khung-danh-gia`](ml-rba-evaluation.md#khung-danh-gia); mô hình: [`model-card-rba.md`](model-card-rba.md); kết quả [`ml-rba-evaluation.md#ket-qua`](ml-rba-evaluation.md#ket-qua). Dữ liệu là tổng hợp ([`rba-data-card.md`](rba-data-card.md)). Mọi số ở FPR 1% (chỉ báo nhầm 1% đăng nhập hợp lệ), giai đoạn test, trọng số dân số, trừ khi ghi khác.

> Cập nhật khi chốt mô hình (26/09/2026): thí nghiệm ở tài liệu này chạy trên các mô hình bản trước (50 đặc trưng). Đề xuất của mục 4.3 (Isolation Forest bỏ nhóm `infra_ip`) đã được chốt nhưng chọn lại trên 92 ATO quá khứ thay vì 38 ca tương lai ([`ml-rba-evaluation.md#chot-mo-hinh`](ml-rba-evaluation.md#chot-mo-hinh)); đề xuất bỏ `infra_ip` khỏi `gbm_attack_ip` không được chọn theo val (val cho `infra_asn`) và cũng bị phủ quyết theo `late`. Các số hold-out, ablation và phân tích lỗi giữ nguyên là của bản trước.

### Tóm tắt

1. Mô hình học từ nhãn không tự bắt được họ tấn công chưa từng thấy. Giấu một họ IP tấn công khỏi huấn luyện thì ở 6 họ mà LightGBM bắt được khi đã thấy (15-56%), recall của họ bị giấu rơi xuống 0,0-1,1% (5 họ) hoặc 11,9% (1 họ); hai họ còn lại nó không bắt được cả khi đã thấy (≤ 1,0%). Hybrid chưa thấy họ: 0,0-2,9%. Bộ phát hiện không cần nhãn cũng yếu: Isolation Forest 0,1-6,2%, kNN 0,1-10,1%. Bỏ các đặc trưng "định danh" (độ hiếm) hay hạ tầng IP không làm mô hình tổng quát tốt hơn. Vì vậy các thí nghiệm này không cho phép kết luận mô hình phát hiện được tấn công mới nhờ so sánh với hành vi bình thường.
2. Với kẻ tấn công mô phỏng thì tổng quát tốt hơn nhiều: giấu Naive vẫn bắt 40,6% (so với 59,1% khi đã thấy), giấu VPN 41,4% (50,9%), giấu Targeted 8,6% (28,5%), hơn Freeman, Isolation Forest và kNN ở kiểu chưa thấy. Lý do: các kiểu này chung một dấu hiệu "thuộc tính/IP lạ với tài khoản".
3. Không có nhóm đặc trưng "đường tắt" nào tự mang tín hiệu ở mô hình học từ kẻ tấn công mô phỏng: sáu nhóm nhịp/lịch sử/hạ tầng/độ hiếm/thiết bị hiện tại mỗi nhóm một mình chỉ đạt 0,0-1,7% (mức ngẫu nhiên); sức mạnh nằm ở nhóm Freeman (40,6% / 27,8% Naive / VPN) và novelty, cộng tương tác với nhịp và IP. Mô hình IP tấn công thì dư thừa (bỏ một nhóm đổi tối đa ±3 điểm) nhưng nhóm độ hiếm một mình (18,4%) hơn cả mô hình đủ 50 đặc trưng (15,0%), và nhóm hạ tầng IP còn làm giảm hiệu năng.
4. Isolation Forest bắt ATO thật nhờ độ hiếm/novelty của nhà mạng, không nhờ nhịp hay lịch sử: bỏ nhóm `novelty`, `rarity` hoặc `infra_asn` làm recall ATO rơi từ 31,6% xuống 10,5-13,2%; bỏ nhóm hạ tầng IP thì tăng gần gấp đôi (60,5%).
5. 103 trong 130 ATO thật bị hybrid bỏ sót (0/46 ở tài khoản chưa có lịch sử), nhưng chúng không "trông bình thường": nhà mạng của chúng hiếm hơn phân vị 99 của đăng nhập hợp lệ (trung vị `rare_asn` của ATO là 12,0; phân vị 99 của đăng nhập hợp lệ là 10,9). Một luật một đặc trưng `rare_asn`, không học gì, bắt 65,8% ATO tương lai, hơn mọi mô hình (hybrid 26,3%). Đây là chẩn đoán chọn sau khi đã thấy ATO nên không phải phép so sánh công bằng, nhưng cho thấy ATO của bộ dữ liệu dễ phát hiện theo một cách mà tấn công ngoài đời chưa chắc có.
6. Báo nhầm tập trung ở đăng nhập từ quốc gia hoặc nhà mạng mới: 8,5% số đăng nhập nhưng 29,8% số báo nhầm (gấp 3,5 lần mức chung).
7. Giới hạn với Targeted: hybrid bắt 58,9% khi kẻ tấn công đăng nhập trong 1 phút sau lần thành công trước nhưng chỉ 6,5% khi cách hơn 30 ngày (mức báo nhầm cùng lát cắt 0,78%): kẻ tấn công biết trọn hồ sơ phiên chỉ lộ ở IP mới, và đăng nhập hợp lệ sau một tháng cũng hay đổi IP.

### 1. Giấu từng họ tấn công IP khỏi huấn luyện

Cách làm: với mỗi họ F, bỏ mọi dòng tấn công của F khỏi train và val (dừng sớm cũng không thấy F), huấn luyện lại `gbm_attack_ip` (cùng siêu tham số và hạt giống), rồi đo recall của chính F ở giai đoạn test (chưa dùng khi học) so với đúng mô hình ấy khi đã thấy F. Luật tinh chỉnh cũng học lại không có F. Isolation Forest và kNN không dùng nhãn nên không đổi. Âm tính = đăng nhập hợp lệ giai đoạn test. RBA gần như không có thiết bị bot (2 trong 2,5 triệu dòng hợp lệ) nên "bot/thiết bị" của kế hoạch được thay bằng loại thiết bị. Họ theo hành vi được xác định bằng thống kê cả giai đoạn của IP, chỉ để phân nhóm khi đánh giá, không dùng làm đặc trưng.

| Họ | Định nghĩa |
|---|---|
| **Chậm và ít** | IP chỉ có ≤ 10 lượt thử trong toàn bộ dữ liệu (dò chậm hoặc thử một lần) |
| **Rải rộng** | IP nhắm > 30 tài khoản thật khác nhau (nhồi/rải mật khẩu quy mô lớn) |
| **Mạng chiếm ưu thế** | IP thuộc ASN 393398, mạng chiếm ~62% số dòng tấn công |
| **Ngoài Mỹ** | IP nguồn không phải Mỹ (Mỹ chiếm 71% số dòng tấn công) |
| **Mạng đuôi (nhóm 0)** | IP thuộc ASN ≠ 393398 với ASN mod 3 = 0 |
| **Mạng đuôi (nhóm 1)** | IP thuộc ASN ≠ 393398 với ASN mod 3 = 1 |
| **Mạng đuôi (nhóm 2)** | IP thuộc ASN ≠ 393398 với ASN mod 3 = 2 |
| **Máy tính / máy tính bảng** | dòng tấn công từ máy tính hoặc máy tính bảng (họ thiểu số: 13%, còn lại là điện thoại) |

Kết quả (recall @ FPR 1%; khoảng tin cậy 95% bootstrap theo IP cho LightGBM; điểm cộng trọng số tầng 2 tối đa 0,2% và Freeman tối đa 2,3% ở mọi họ nên không đưa vào bảng):

| Họ bị giấu | Dòng test (số IP) | % dòng tấn công bị loại khỏi huấn luyện | Luật tinh chỉnh (học không có họ) | Isolation Forest | kNN | **LightGBM đã thấy họ** | **LightGBM chưa thấy họ** | Hybrid chưa thấy họ |
|---|---|---|---|---|---|---|---|---|
| **Chậm và ít** | 343 (194) | 7% | 0.0% | 5.2% | 3.1% | 1.0% [0%-2%] | 0.0% [0%-0%] | 2.2% |
| **Rải rộng** | 4,706 (246) | 77% | 0.2% | 0.4% | 0.8% | 15.1% [11%-20%] | 0.8% [0%-1%] | 0.9% |
| **Mạng chiếm ưu thế** | 3,757 (117) | 60% | 0.0% | 0.1% | 0.1% | 0.5% [0%-2%] | 0.0% [0%-0%] | 0.0% |
| **Ngoài Mỹ** | 1,426 (384) | 31% | 0.1% | 3.7% | 5.1% | 26.6% [16%-37%] | 0.0% [0%-0%] | 2.1% |
| **Mạng đuôi (nhóm 0)** | 455 (157) | 11% | 0.0% | 1.2% | 1.0% | 55.0% [46%-66%] | 11.9% [8%-17%] | 2.2% |
| **Mạng đuôi (nhóm 1)** | 890 (254) | 16% | 2.4% | 0.9% | 0.8% | 55.6% [43%-66%] | 1.1% [0%-3%] | 0.6% |
| **Mạng đuôi (nhóm 2)** | 607 (116) | 13% | 0.3% | 6.2% | 10.1% | 43.9% [22%-63%] | 0.6% [0%-2%] | 2.9% |
| **Máy tính / máy tính bảng** | 739 (229) | 14% | 1.0% | 3.1% | 6.3% | 33.4% [20%-45%] | 0.1% [0%-0%] | 2.3% |

Nhận xét:

- Mô hình có giám sát gần như mù với họ chưa thấy: 0,0-1,1% ở 7/8 họ; ngoại lệ mạng đuôi nhóm 0 (11,9%). Cùng mô hình khi đã thấy họ đạt 15-56% (6 họ bắt được). Khoảng cách này là điều mà "học từ nhãn" không vượt qua được, dù đã bỏ chính đặc trưng định danh (mục 1.1).
- Bộ phát hiện không nhãn không phụ thuộc họ nhưng yếu: Isolation Forest 0,1-6,2%, kNN 0,1-10,1%. Đó là mức "bắt kiểu mới" thật sự của bộ phát hiện bất thường trên các họ này: một vài phần trăm ở FPR 1%; bộ tốt hơn trong hai bộ cao hơn LightGBM chưa thấy họ ở 5/8 họ và cao hơn luật (0,0-2,4%), nhưng xa mức 15-56% của mô hình đã thấy họ.
- Hai họ mà mô hình không bắt được ngay cả khi đã thấy: "chậm và ít" (1,0%) và "mạng chiếm ưu thế" (0,5%). Mạng thứ hai chiếm 60-66% số dòng tấn công (train, test): phần lớn lưu lượng tấn công của RBA đến từ một mạng mà mô hình không phân biệt được với lưu lượng thường, đây là lý do recall tổng thể của `gbm_attack_ip` chỉ 15%.
- Mạng đuôi (ASN khác nhóm nào cũng 44-56% khi đã thấy, 0,6-11,9% khi giấu nhóm ấy): mô hình nhận ra "các mạng tấn công đã biết", và không chuyển sang mạng khác dù cùng nhóm hành vi. Đây là dạng học thuộc theo mạng mà cắt IP theo nhóm không ngăn được: IP tách rời nhưng mạng thì chung.
- Hybrid chưa thấy họ (0,0-2,9%) ngang hoặc thấp hơn Isolation Forest/kNN: khi thành phần IP tấn công mất họ, khả năng bắt chỉ còn đến từ Isolation Forest và mô hình chiếm tài khoản.

#### 1.1 Bỏ đặc trưng "định danh" có giúp tổng quát không?

Giả thuyết: mô hình chỉ thuộc lòng mạng/quốc gia nhờ nhóm `rarity`. Thử ba biến thể đặc trưng (mỗi biến thể huấn luyện lại cho mỗi họ; ô = "đã thấy → chưa thấy"):

| Họ bị giấu | Dòng test | đủ 50 đặc trưng | bỏ độ hiếm (43) | bỏ hạ tầng IP (43) | chỉ độ hiếm (7) |
|---|---|---|---|---|---|
| **Chậm và ít** | 343 | 1.0% → **0.0%** | 0.2% → **0.0%** | 0.0% → **0.0%** | 0.9% → **0.9%** |
| **Rải rộng** | 4,706 | 15.1% → **0.8%** | 12.5% → **0.3%** | 20.1% → **1.1%** | 20.7% → **0.7%** |
| **Mạng chiếm ưu thế** | 3,757 | 0.5% → **0.0%** | 0.1% → **0.0%** | 9.1% → **0.0%** | 9.9% → **0.0%** |
| **Ngoài Mỹ** | 1,426 | 26.6% → **0.0%** | 14.1% → **0.9%** | 19.8% → **0.0%** | 18.1% → **0.0%** |
| **Mạng đuôi (nhóm 0)** | 455 | 55.0% → **11.9%** | 38.9% → **11.8%** | 28.4% → **0.0%** | 33.9% → **0.6%** |
| **Mạng đuôi (nhóm 1)** | 890 | 55.6% → **1.1%** | 54.2% → **2.8%** | 53.8% → **0.0%** | 52.1% → **0.0%** |
| **Mạng đuôi (nhóm 2)** | 607 | 43.9% → **0.6%** | 26.5% → **1.2%** | 26.9% → **0.0%** | 26.2% → **0.0%** |
| **Máy tính / máy tính bảng** | 739 | 33.4% → **0.1%** | 13.9% → **0.0%** | 25.2% → **0.0%** | 23.1% → **1.6%** |

Không biến thể nào cứu được: chưa thấy họ vẫn 0,0-2,8% (trừ mạng đuôi nhóm 0 khi bỏ độ hiếm: 11,8%, như mô hình đủ 11,9%). Kết luận: vấn đề không phải một nhóm đặc trưng "gian lận"; các họ khác nhau về hành vi nên mẫu học từ họ này không áp lên họ kia bằng bất kỳ tập đặc trưng nào ở đây.

### 2. Giấu từng kiểu kẻ tấn công mô phỏng

Cùng cách làm cho `gbm_attacker_sim`: bỏ kiểu kẻ tấn công đó khỏi train và val (nạn nhân giai đoạn train/val), chấm trên đúng kiểu đó ở test. "Học chỉ từ Naive" kiểm tra khả năng leo từ kẻ tấn công yếu lên mạnh.

| Học từ | Chấm trên | Ca dương | `freeman_all` | `isolation_forest` | `knn_distance` | `gbm_attacker_sim (đã thấy kiểu)` | `gbm_attacker_sim (chưa thấy kiểu)` | `hybrid (đã thấy kiểu)` | `hybrid (chưa thấy kiểu)` |
|---|---|---|---|---|---|---|---|---|---|
| vpn + targeted | **naive** (chưa thấy) | 2,000 | 35.0% | 11.8% | 14.2% | 59.1% | 40.6% [38%-43%] | 47.1% | 30.3% [28%-32%] |
| naive + targeted | **vpn** (chưa thấy) | 1,995 | 26.5% | 6.0% | 8.2% | 50.9% | 41.4% [39%-44%] | 37.2% | 29.6% [27%-31%] |
| naive + vpn | **targeted** (chưa thấy) | 1,916 | 1.5% | 0.5% | 0.9% | 28.5% | 8.6% [7%-10%] | 17.8% | 4.3% [3%-5%] |
| naive | **vpn** (chưa thấy) | 1,995 | 26.5% | 6.0% | 8.2% | 50.9% | 46.5% [44%-49%] | 37.2% | 31.6% [29%-33%] |
| naive | **targeted** (chưa thấy) | 1,916 | 1.5% | 0.5% | 0.9% | 28.5% | 8.4% [7%-10%] | 17.8% | 4.3% [3%-5%] |

- Tổng quát một phần và tốt hơn bộ phát hiện không học: giấu Naive còn 40,6% (69% so với khi đã thấy), giấu VPN còn 41,4% (81%), học chỉ từ Naive vẫn bắt 46,5% VPN. Cao hơn Freeman ở Naive (35,0%), VPN (26,5%) và ở Targeted (8,6% so với 1,5%), cao hơn hẳn Isolation Forest và kNN.
- Targeted là bước nhảy khó: chưa thấy chỉ 8,4-8,6%, khi đã thấy 28,5%. Dấu hiệu của Targeted (IP mới sát lần đăng nhập trước, mục 6) không có ở hai kiểu yếu hơn nên phải học riêng.
- Giải thích khả dĩ (chưa kiểm chứng riêng): ba kiểu này chung một dấu hiệu tổng quát "thuộc tính/IP lạ so với lịch sử tài khoản" mà mô hình học được từ hai kiểu còn lại; các họ IP tấn công thì khác nhau về mạng/hành vi. Lưu ý: cả ba kiểu do nhóm mô phỏng theo cùng một khuôn nên tổng quát giữa chúng dễ hơn kẻ tấn công thật; đây là cận trên lạc quan.

### 3. ATO thật: họ chưa từng thấy theo thiết kế

141 ca ATO không bao giờ vào huấn luyện hay chọn mô hình nên là họ "chưa từng thấy" theo thiết kế (kết quả ở [`ml-rba-evaluation.md#ket-qua`](ml-rba-evaluation.md#ket-qua) mục 3): LightGBM học từ IP tấn công và từ kẻ tấn công mô phỏng bắt 0%, Isolation Forest bắt 42,1% [26-55%], hybrid 26,3% [13-39%]. Mục 4.3 và 5.1 giải thích vì sao.

### 4. Ablation theo nhóm đặc trưng

Huấn luyện lại (cùng siêu tham số, hạt giống, dừng sớm trên val) với: bỏ một nhóm (8 nhóm), chỉ một nhóm, bỏ 1 và 3 đặc trưng quan trọng nhất. Ô = giá trị (thay đổi so với đối chứng, điểm phần trăm). Nhóm: `cur` (2 đặc trưng), `novelty` (9), `history` (3), `rhythm` (8), `freeman` (8), `rarity` (7), `infra_ip` (7), `infra_asn` (6).

#### 4.1 LightGBM học từ nhãn IP tấn công (recall @ FPR 1%, `attack_ip/test`)

| Cấu hình | Số đặc trưng | `attack_ip/test` |
|---|---|---|
| tất cả (đối chứng) | 50 | 15.0% (+0.0) |
| bỏ nhóm `cur` | 48 | 14.8% (-0.1) |
| bỏ nhóm `novelty` | 41 | 15.1% (+0.2) |
| bỏ nhóm `history` | 47 | 14.8% (-0.1) |
| bỏ nhóm `rhythm` | 42 | 14.4% (-0.5) |
| bỏ nhóm `freeman` | 42 | 14.6% (-0.4) |
| bỏ nhóm `rarity` | 43 | 12.1% (-2.9) |
| bỏ nhóm `infra_ip` | 43 | 17.8% (+2.8) |
| bỏ nhóm `infra_asn` | 44 | 14.6% (-0.4) |
| chỉ nhóm `cur` | 2 | 0.0% (-15.0) |
| chỉ nhóm `novelty` | 9 | 0.2% (-14.8) |
| chỉ nhóm `history` | 3 | 3.0% (-11.9) |
| chỉ nhóm `rhythm` | 8 | 3.7% (-11.2) |
| chỉ nhóm `freeman` | 8 | 7.6% (-7.4) |
| chỉ nhóm `rarity` | 7 | 18.4% (+3.5) |
| chỉ nhóm `infra_ip` | 7 | 4.6% (-10.4) |
| chỉ nhóm `infra_asn` | 6 | 12.8% (-2.2) |
| bỏ đặc trưng quan trọng nhất | 49 | 17.8% (+2.9) |
| bỏ 3 đặc trưng quan trọng nhất | 47 | 15.8% (+0.8) |

- Không phụ thuộc mong manh vào một đặc trưng hay một nhóm: bỏ bất kỳ nhóm nào ngoài `rarity` (−2,9) và `infra_ip` (+2,8) đổi ≤ 0,5 điểm; bỏ đặc trưng quan trọng nhất (`ip_prior_attempts_all`, 25% gain) thậm chí tăng 2,9 điểm, bỏ ba đặc trưng đầu (thêm `asn_fail_ratio_24h`, `rare_country`) tăng 0,8.
- Tín hiệu nằm ở nhóm độ hiếm và ASN: `rarity` một mình đạt 18,4% (hơn cả 15,0% của mô hình đủ), `infra_asn` 12,8%; các nhóm còn lại một mình ≤ 7,6%, `cur` và `novelty` gần 0.
- Nhóm `infra_ip` làm hại ở test (bỏ nó: 15,0% → 17,8%). Đây là đặc trưng theo IP cụ thể (số lượt thử trước đó của chính IP) nên dễ khớp thừa IP của train. Đề xuất chọn lại nhóm đặc trưng trên val (không chọn trên test).

#### 4.2 LightGBM học từ kẻ tấn công mô phỏng (recall @ FPR 1%)

| Cấu hình | Số đặc trưng | `attacker/naive` | `attacker/vpn` | `attacker/targeted` | `ato/future` |
|---|---|---|---|---|---|
| tất cả (đối chứng) | 50 | 59.1% (+0.0) | 50.9% (+0.0) | 28.5% (+0.0) | 0.0% (+0.0) |
| bỏ nhóm `cur` | 48 | 58.6% (-0.5) | 50.9% (-0.1) | 28.9% (+0.3) | 0.0% (+0.0) |
| bỏ nhóm `novelty` | 41 | 58.1% (-1.0) | 48.8% (-2.2) | 29.0% (+0.4) | 5.3% (+5.3) |
| bỏ nhóm `history` | 47 | 59.6% (+0.5) | 51.0% (+0.1) | 28.6% (+0.1) | 0.0% (+0.0) |
| bỏ nhóm `rhythm` | 42 | 54.8% (-4.3) | 43.7% (-7.3) | 20.0% (-8.6) | 0.0% (+0.0) |
| bỏ nhóm `freeman` | 42 | 58.8% (-0.3) | 50.7% (-0.2) | 27.6% (-1.0) | 0.0% (+0.0) |
| bỏ nhóm `rarity` | 43 | 57.4% (-1.7) | 49.4% (-1.5) | 27.2% (-1.3) | 0.0% (+0.0) |
| bỏ nhóm `infra_ip` | 43 | 52.6% (-6.5) | 44.2% (-6.8) | 21.6% (-7.0) | 0.0% (+0.0) |
| bỏ nhóm `infra_asn` | 44 | 58.5% (-0.6) | 49.7% (-1.2) | 28.8% (+0.2) | 0.0% (+0.0) |
| chỉ nhóm `cur` | 2 | 0.2% (-58.9) | 0.2% (-50.8) | 0.0% (-28.5) | 0.0% (+0.0) |
| chỉ nhóm `novelty` | 9 | 25.6% (-33.5) | 4.6% (-46.3) | 0.5% (-28.1) | 10.5% (+10.5) |
| chỉ nhóm `history` | 3 | 1.4% (-57.7) | 1.2% (-49.8) | 0.9% (-27.6) | 0.0% (+0.0) |
| chỉ nhóm `rhythm` | 8 | 1.2% (-57.9) | 1.7% (-49.3) | 1.2% (-27.3) | 0.0% (+0.0) |
| chỉ nhóm `freeman` | 8 | 40.6% (-18.5) | 27.8% (-23.2) | 3.6% (-24.9) | 23.7% (+23.7) |
| chỉ nhóm `rarity` | 7 | 1.1% (-58.0) | 0.9% (-50.0) | 1.0% (-27.6) | 0.0% (+0.0) |
| chỉ nhóm `infra_ip` | 7 | 0.8% (-58.3) | 0.8% (-50.2) | 0.7% (-27.8) | 2.6% (+2.6) |
| chỉ nhóm `infra_asn` | 6 | 1.2% (-57.9) | 0.9% (-50.1) | 1.1% (-27.4) | 0.0% (+0.0) |
| bỏ đặc trưng quan trọng nhất | 49 | 59.0% (-0.1) | 50.6% (-0.4) | 28.2% (-0.4) | 5.3% (+5.3) |
| bỏ 3 đặc trưng quan trọng nhất | 47 | 53.6% (-5.5) | 44.1% (-6.9) | 16.8% (-11.7) | 0.0% (+0.0) |

- Không nhóm "đường tắt" nào tự mang tín hiệu: `cur`, `history`, `rhythm`, `rarity`, `infra_ip`, `infra_asn`, sáu nhóm mà kiểm định dấu vân tay yêu cầu phải ≈ 0,5, mỗi nhóm một mình chỉ đạt 0,0-1,7%, tức mức ngẫu nhiên. Sức mạnh đến từ `freeman` (40,6% / 27,8% Naive / VPN) và `novelty` (25,6% / 4,6%).
- Targeted cần kết hợp: `freeman` một mình chỉ 3,6% nhưng mô hình đủ 28,5%; bỏ `rhythm` mất 8,6 điểm, bỏ `infra_ip` mất 7,0; bỏ riêng đặc trưng đầu (`new_ip`) gần như không đổi (−0,4) vì `llr_ip` mã hoá cùng thông tin, nhưng bỏ cả ba (`new_ip`, `llr_sum`, `llr_ip`) mất 11,7, đúng tương tác "IP mới × khoảng cách từ lần thành công trước" (mục 6), không phải một đặc trưng đơn lẻ.
- Cấu hình bổ sung (giả thuyết: kẻ tấn công mô phỏng hoà lẫn về hạ tầng theo thiết kế nên hạ tầng/độ hiếm chỉ dạy mô hình "hạ tầng lạ = an toàn"):

| Cấu hình | Số đặc trưng | `attacker/naive` | `attacker/vpn` | `attacker/targeted` | `ato/future` |
|---|---|---|---|---|---|
| tất cả (đối chứng) | 50 | 59.1% (+0.0) | 50.9% (+0.0) | 28.5% (+0.0) | 0.0% (+0.0) |
| chỉ các nhóm quan hệ với lịch sử (`novelty`, `freeman`, `rhythm`, `history`) | 28 | 47.7% (-11.4) | 37.7% (-13.2) | 16.2% (-12.4) | 2.6% (+2.6) |
| bỏ nhóm `rarity` + `infra_asn` | 37 | 55.8% (-3.3) | 47.4% (-3.6) | 25.2% (-3.3) | 5.3% (+5.3) |
| bỏ nhóm `rarity` + `infra_asn` + `infra_ip` | 30 | 47.2% (-11.8) | 39.4% (-11.5) | 16.1% (-12.4) | 2.6% (+2.6) |

Bỏ `rarity` + `infra_asn` chỉ mất 3,3 điểm và không làm mô hình bắt ATO thật (0% → 5,3%). Cột `ato/future` chỉ là chẩn đoán, không dùng để chọn: nó cho thấy mô hình học từ kẻ tấn công mô phỏng không chuyển sang ATO thật dưới bất kỳ tập đặc trưng nào thử ở đây, trừ `chỉ freeman` (23,7% ATO tương lai, thấp hơn 18,5 điểm ở Naive), gợi ý mô hình chỉ dùng quan hệ với lịch sử tổng quát hơn nhưng kém hơn trên chính họ mô phỏng.

#### 4.3 Isolation Forest và ATO thật (recall @ FPR 1%)

Isolation Forest nhẹ (100 cây, 200.000 dòng) để chạy 17 cấu hình, nên đối chứng (31,6%) thấp hơn Isolation Forest chính (42,1%); đọc thay đổi tương đối.

| Cấu hình | Số đặc trưng | `ato/future` | `ato/all` |
|---|---|---|---|
| tất cả (đối chứng) | 50 | 31.6% (+0.0) | 38.5% (+0.0) |
| bỏ nhóm `cur` | 48 | 39.5% (+7.9) | 42.3% (+3.8) |
| bỏ nhóm `novelty` | 41 | 10.5% (-21.1) | 11.5% (-26.9) |
| bỏ nhóm `history` | 47 | 39.5% (+7.9) | 40.8% (+2.3) |
| bỏ nhóm `rhythm` | 42 | 28.9% (-2.6) | 33.8% (-4.6) |
| bỏ nhóm `freeman` | 42 | 34.2% (+2.6) | 40.8% (+2.3) |
| bỏ nhóm `rarity` | 43 | 13.2% (-18.4) | 15.4% (-23.1) |
| bỏ nhóm `infra_ip` | 43 | 60.5% (+28.9) | 54.6% (+16.2) |
| bỏ nhóm `infra_asn` | 44 | 10.5% (-21.1) | 12.3% (-26.2) |
| chỉ nhóm `cur` | 2 | 0.0% (-31.6) | 0.0% (-38.5) |
| chỉ nhóm `novelty` | 9 | 39.5% (+7.9) | 33.8% (-4.6) |
| chỉ nhóm `history` | 3 | 0.0% (-31.6) | 0.8% (-37.7) |
| chỉ nhóm `rhythm` | 8 | 5.3% (-26.3) | 4.6% (-33.8) |
| chỉ nhóm `freeman` | 8 | 5.3% (-26.3) | 5.4% (-33.1) |
| chỉ nhóm `rarity` | 7 | 34.2% (+2.6) | 40.0% (+1.5) |
| chỉ nhóm `infra_ip` | 7 | 0.0% (-31.6) | 0.0% (-38.5) |
| chỉ nhóm `infra_asn` | 6 | 18.4% (-13.2) | 18.5% (-20.0) |

ROC-AUC tương ứng:

| Cấu hình | Số đặc trưng | `ato/future` | `ato/all` |
|---|---|---|---|
| tất cả (đối chứng) | 50 | 0.948 (+0.000) | 0.936 (+0.000) |
| bỏ nhóm `cur` | 48 | 0.930 (-0.018) | 0.920 (-0.016) |
| bỏ nhóm `novelty` | 41 | 0.924 (-0.024) | 0.929 (-0.008) |
| bỏ nhóm `history` | 47 | 0.956 (+0.008) | 0.941 (+0.005) |
| bỏ nhóm `rhythm` | 42 | 0.950 (+0.002) | 0.945 (+0.009) |
| bỏ nhóm `freeman` | 42 | 0.949 (+0.001) | 0.944 (+0.008) |
| bỏ nhóm `rarity` | 43 | 0.886 (-0.062) | 0.858 (-0.079) |
| bỏ nhóm `infra_ip` | 43 | 0.962 (+0.014) | 0.954 (+0.017) |
| bỏ nhóm `infra_asn` | 44 | 0.825 (-0.123) | 0.820 (-0.116) |
| chỉ nhóm `cur` | 2 | 0.667 (-0.281) | 0.710 (-0.226) |
| chỉ nhóm `novelty` | 9 | 0.681 (-0.267) | 0.639 (-0.297) |
| chỉ nhóm `history` | 3 | 0.461 (-0.487) | 0.491 (-0.445) |
| chỉ nhóm `rhythm` | 8 | 0.583 (-0.365) | 0.584 (-0.352) |
| chỉ nhóm `freeman` | 8 | 0.687 (-0.261) | 0.607 (-0.329) |
| chỉ nhóm `rarity` | 7 | 0.959 (+0.011) | 0.965 (+0.029) |
| chỉ nhóm `infra_ip` | 7 | 0.271 (-0.677) | 0.312 (-0.624) |
| chỉ nhóm `infra_asn` | 6 | 0.956 (+0.008) | 0.942 (+0.006) |

- Khả năng bắt ATO nằm ở mới lạ/độ hiếm của nhà mạng: bỏ `novelty` (−21,1 điểm), `rarity` (−18,4) hoặc `infra_asn` (−21,1) làm gần như mất; `novelty` hoặc `rarity` một mình bằng hoặc hơn mô hình đủ (39,5% và 34,2% so với 31,6%). Nhịp, Freeman, lịch sử, thiết bị một mình chỉ 5,3%, 5,3%, 0,0%, 0,0%.
- Nhóm hạ tầng IP làm loãng tín hiệu: bỏ nó tăng recall từ 31,6% lên 60,5% (ATO tương lai) và 38,5% lên 54,6% (130 ca). Số đếm hoạt động của từng IP là nhiễu đối với ATO.
- Kết luận: ATO của bộ dữ liệu này phân biệt được bằng "đăng nhập từ nhà mạng lạ/hiếm", không nhờ hành vi. Đúng như chẩn đoán một luật ở mục 5.1.

#### 4.4 Kết luận về "đường tắt"

- Mô hình học từ kẻ tấn công mô phỏng không dựa vào nhóm nhịp/lịch sử/hạ tầng/độ hiếm/thiết bị (kiểm định dấu vân tay ↔ ablation ở đây đồng thuận): bằng chứng bộ mô phỏng sau bảy lần sửa không còn lối tắt theo nhóm. Không loại trừ được lối tắt theo tương tác nhiều đặc trưng.
- Mô hình IP tấn công không mong manh nhưng thiên về danh tính mạng/quốc gia (nhóm `rarity` một mình đủ; không tổng quát sang mạng chưa thấy, mục 1) và có nhóm `infra_ip` thừa.
- Với ATO thật, sức mạnh của Isolation Forest đến từ một dấu hiệu duy nhất (nhà mạng lạ).

### 5. Phân tích lỗi

#### 5.1 ATO thật nào bị bỏ sót

Ngưỡng hybrid chọn trên val cho FPR 1% (2,410). 130 ca sau warm-up:

| Lát cắt ca ATO | Số ca | Hybrid bắt được | Do `ip_tan_cong` | Do `chiem_tai_khoan` | Do `bat_thuong` |
|---|---|---|---|---|---|
| tất cả (130 ca) | 130 | 27 (21%) | 0 | 2 | 25 |
| tương lai (test) | 38 | 10 (26%) | 0 | 1 | 9 |
| quá khứ | 92 | 17 (18%) | 0 | 1 | 16 |
| lịch sử: chưa có lịch sử | 46 | 0 (0%) | 0 | 0 | 0 |
| lịch sử: mỏng (1-4) | 50 | 10 (20%) | 0 | 0 | 10 |
| lịch sử: dày (≥ 5) | 34 | 17 (50%) | 0 | 2 | 15 |
| IP bị gắn nhãn tấn công | 70 | 14 (20%) | 0 | 1 | 13 |
| IP không gắn nhãn | 60 | 13 (22%) | 0 | 1 | 12 |

- Tài khoản chưa có lịch sử: 0/46; mỏng 20%; dày 50%. Thành phần bắt được ATO là Isolation Forest (`bat_thuong`: 25/27 ca); mô hình IP tấn công (`ip_tan_cong`) không bắt ca nào dù 70/130 ca đến từ IP đã bị gắn nhãn tấn công, giải thích khả dĩ: đó là đăng nhập thành công vào tài khoản thật, không giống lưu lượng dò mật khẩu của chính IP ấy. Bắt được 20% ca từ IP gắn nhãn và 22% ca từ IP không gắn nhãn: nhãn IP không giúp gì.

Trung vị các đặc trưng chính của ca bắt được và bỏ sót:

| Đặc trưng (trung vị) | bắt được | bỏ sót |
|---|---|---|
| `rare_asn` | 12.84 | 11.85 |
| `rare_country` | 6.82 | 6.51 |
| `new_country` | 1.00 | 1.00 |
| `new_asn` | 1.00 | 1.00 |
| `new_ip` | 1.00 | 1.00 |
| `ip_prior_attempts_all` | 1.00 | 0.00 |
| `asn_attempts_24h` | 1.00 | 1.00 |
| `u_secs_since_last_success` | 605,894.69 | 2,399,525.50 |
| `u_n_success` | 6.00 | 1.00 |
| `llr_sum` | 9.78 | 0.00 |
| `số ca` | 27 | 103 |

- Ca bỏ sót không có gì bình thường về nhà mạng: `rare_asn` trung vị 11,85 (bắt được: 12,84), cao hơn phân vị 99 của đăng nhập hợp lệ (10,92). Cái khác là lịch sử: bỏ sót có trung vị 1 lần thành công trước đó (bắt được: 6), `llr_sum` 0 (không có gì để so). Isolation Forest cần novelty theo lịch sử để nổi bật; tài khoản mỏng/mới thì tín hiệu độ hiếm bị chìm trong 50 chiều.
- Chẩn đoán một đặc trưng (không học): điểm = đúng một đặc trưng độ hiếm:

| Bài | Điểm = một đặc trưng | ROC-AUC | Recall @ FPR 1% | Recall @ FPR 0,1% | Chưa có lịch sử | Mỏng | Dày |
|---|---|---|---|---|---|---|---|
| `ato/future` (38 ca) | `rare_asn` | 0.986 | 65.8% | 13.2% | 62% | 75% | 50% |
| `ato/future` (38 ca) | `rare_country` | 0.923 | 5.3% | 2.6% | 0% | 10% | 0% |
| `ato/future` (38 ca) | `rare_asn + rare_country` | 0.980 | 71.1% | 10.5% | 75% | 80% | 50% |
| `ato/future` (38 ca) | `rare_ip` | 0.773 | 0.0% | 0.0% | 0% | 0% | 0% |
| `ato/all` (130 ca) | `rare_asn` | 0.967 | 64.6% | 11.5% | 72% | 68% | 50% |
| `ato/all` (130 ca) | `rare_country` | 0.936 | 7.7% | 1.5% | 7% | 6% | 12% |
| `ato/all` (130 ca) | `rare_asn + rare_country` | 0.973 | 69.2% | 6.2% | 74% | 76% | 53% |
| `ato/all` (130 ca) | `rare_ip` | 0.771 | 3.1% | 0.0% | 4% | 2% | 3% |

  `rare_asn` bắt 65,8% ATO tương lai (62% ở tài khoản chưa có lịch sử), hơn mọi mô hình. Phân vị của `rare_asn` ở đăng nhập hợp lệ: trung vị 2,06; phân vị 95: 7,91; phân vị 99: 10,92; ATO tương lai: trung vị 12,23. Đây là chẩn đoán chọn sau khi thấy ATO (nên không công bằng với các mô hình đã đánh giá) và ATO của RBA nhiều khả năng mang đặc điểm nhân tạo của cách tạo dữ liệu; nhưng nó cho thấy trên bộ dữ liệu này không thể tuyên bố mô hình học máy tốt hơn luật ở bài ATO: một luật độ hiếm nhà mạng đơn giản cho kết quả tốt hơn.

#### 5.2 Đăng nhập hợp lệ nào bị báo nhầm

Đăng nhập hợp lệ thành công giai đoạn test, chia theo kiểu (kiểu đứng trước thắng nếu khớp nhiều kiểu). RBA có thể chứa tấn công chưa gắn nhãn nên một phần "báo nhầm" có thể đúng.

Ngưỡng 2.410; tỉ lệ báo nhầm thực tế trên test 1.02% (477,017 đăng nhập hợp lệ thành công).

| Kiểu đăng nhập hợp lệ | % đăng nhập | % bị báo nhầm | Gấp mấy lần mức chung | % trong số báo nhầm | Thành phần báo (`ip` / `chiếm TK` / `bất thường`) |
|---|---|---|---|---|---|
| Tài khoản chưa có lịch sử | 18.0% | 0.57% | 0.6× | 10.1% | 80% / 0% / 20% |
| Quốc gia hoặc nhà mạng mới với tài khoản | 8.5% | 3.58% | 3.5× | 29.8% | 12% / 41% / 47% |
| IP có hoạt động lạ (nhiều tài khoản / nhiều lần thất bại) | 17.1% | 1.35% | 1.3× | 22.7% | 17% / 14% / 69% |
| Thiết bị/trình duyệt mới hoàn toàn | 26.5% | 0.63% | 0.6× | 16.5% | 6% / 69% / 25% |
| IP mới sau khi nghỉ > 30 ngày | 1.2% | 0.09% | 0.1× | 0.1% | 60% / 27% / 13% |
| Không thuộc kiểu nào ở trên | 28.6% | 0.74% | 0.7× | 20.8% | 22% / 26% / 52% |

- Quốc gia hoặc nhà mạng mới với tài khoản là kiểu bị báo nhầm nhiều nhất (3,58%, gấp 3,5 lần mức chung) và chiếm gần ba mươi phần trăm số báo nhầm, do `chiem_tai_khoan` (41%) và `bat_thuong` (47%). Đó là hành vi "hợp lý nhưng đáng ngờ": người đi du lịch hoặc đổi mạng bị xác thực lại; đổi lại chính kiểu này cũng là dấu hiệu chiếm tài khoản.
- Tài khoản chưa có lịch sử không bị báo nhầm nhiều (0,6×), và 80% báo nhầm ở nhóm này do mô hình IP tấn công (IP có hoạt động lạ), không do so với lịch sử.
- Các kiểu còn lại bị báo nhầm 0,1-1,3× mức chung: báo nhầm không dồn vào một nhóm người dùng nào khác.

### 6. Giới hạn với kẻ tấn công Targeted

Targeted (mô phỏng) biết trọn hồ sơ phiên của nạn nhân và chỉ khác ở IP. Hybrid bắt 17,8% ở FPR 1%; bảng dưới tách theo khoảng cách từ lần đăng nhập thành công trước của nạn nhân. Ngưỡng chọn trên val (chỉ tài khoản đã có lịch sử); trong ngoặc là tỉ lệ báo nhầm của đăng nhập hợp lệ cùng lát cắt ở ngưỡng ấy:

| Lát cắt | Ca dương | Bắt được @FPR 1.0% (báo nhầm cùng lát cắt) | Bắt được @FPR 0.1% (báo nhầm cùng lát cắt) |
|---|---|---|---|
| < 1 phút | 56 | 58.9% (1.79%) | 32.1% (0.36%) |
| 1-10 phút | 178 | 52.2% (2.09%) | 19.7% (0.34%) |
| 10 phút-1 giờ | 94 | 42.6% (1.90%) | 17.0% (0.34%) |
| 1-24 giờ | 267 | 25.8% (1.21%) | 6.7% (0.16%) |
| 1-7 ngày | 383 | 12.5% (0.75%) | 2.3% (0.07%) |
| 7-30 ngày | 446 | 8.7% (0.65%) | 1.6% (0.03%) |
| > 30 ngày | 492 | 6.5% (0.78%) | 0.8% (0.04%) |

Theo độ dày lịch sử:

| Lát cắt | Ca dương | Bắt được @FPR 1.0% (báo nhầm cùng lát cắt) | Bắt được @FPR 0.1% (báo nhầm cùng lát cắt) |
|---|---|---|---|
| mỏng (1-4) | 571 | 11.9% (0.85%) | 2.3% (0.05%) |
| dày (≥ 5) | 1,345 | 21.3% (1.17%) | 7.0% (0.17%) |

Nguyên nhân gốc: đăng nhập hợp lệ đổi IP thường xuyên hơn nhiều khi cách lâu (đăng nhập hợp lệ thành công của tài khoản đã có lịch sử, giai đoạn test):

| Khoảng cách từ lần thành công trước | % đăng nhập hợp lệ | % dùng IP mới |
|---|---|---|
| < 1 phút | 4.0% | 2.4% |
| 1-10 phút | 10.7% | 5.4% |
| 10 phút-1 giờ | 5.1% | 12.0% |
| 1-24 giờ | 11.2% | 22.3% |
| 1-7 ngày | 17.2% | 35.1% |
| 7-30 ngày | 21.4% | 53.9% |
| > 30 ngày | 30.3% | 75.9% |

Đối chiếu Naive (thuộc tính lạ hoàn toàn so với nạn nhân):

| Lát cắt | Ca dương | Bắt được @FPR 1.0% (báo nhầm cùng lát cắt) | Bắt được @FPR 0.1% (báo nhầm cùng lát cắt) |
|---|---|---|---|
| < 1 phút | 74 | 98.6% (1.79%) | 91.9% (0.36%) |
| 1-10 phút | 185 | 83.8% (2.09%) | 50.8% (0.34%) |
| 10 phút-1 giờ | 78 | 70.5% (1.90%) | 33.3% (0.34%) |
| 1-24 giờ | 268 | 67.5% (1.21%) | 38.1% (0.16%) |
| 1-7 ngày | 382 | 54.7% (0.75%) | 28.0% (0.07%) |
| 7-30 ngày | 503 | 29.2% (0.65%) | 13.7% (0.03%) |
| > 30 ngày | 510 | 26.7% (0.78%) | 11.6% (0.04%) |

- Khoảng cách quyết định: Targeted bắt được 58,9% trong 1 phút nhưng chỉ 12,5% ở 1-7 ngày và 6,5% sau hơn 30 ngày (báo nhầm cùng lát cắt 0,78%). Gần một nửa ca Targeted (938/1.916) cách hơn 7 ngày. Ở FPR 0,1% thì còn 0,8% sau 30 ngày. Lý do (bảng "IP mới" ở trên): đăng nhập hợp lệ dùng IP mới chỉ 2,4% khi vừa đăng nhập trong 1 phút nhưng 75,9% khi cách hơn 30 ngày, kẻ tấn công Targeted luôn có IP mới nên chỉ nổi bật ở khoảng cách ngắn.
- Ngay cả Naive cũng rơi từ 98,6% xuống 26,7% khi cách hơn 30 ngày: hệ thống dựa vào quan hệ với lần đăng nhập gần nhất nên kém với tài khoản ít đăng nhập.
- Giả định quan trọng (đã nêu ở [`ml-rba-evaluation.md#khung-danh-gia`](ml-rba-evaluation.md#khung-danh-gia) mục 5.3): kẻ tấn công mô phỏng đăng nhập "đúng nhịp" của nạn nhân. Kẻ tấn công thật đăng nhập độc lập; phân phối khoảng cách của họ khác (dài hơn), nên kết quả ngoài đời có thể thấp hơn bảng trên.
- Sàn lý thuyết: kẻ tấn công dùng đúng IP, thiết bị và nhà mạng của nạn nhân (proxy trên máy nạn nhân, đánh cắp phiên) có đặc trưng giống hệt một đăng nhập thật, nên recall bằng đúng tỉ lệ báo nhầm, không phương pháp chấm điểm theo thuộc tính đăng nhập nào phát hiện được. Cần biện pháp khác (ràng buộc phiên với thiết bị, dấu vân tay thiết bị, hành vi sau đăng nhập).

### 7. Kết luận

| Khẳng định | Có chứng cứ? | Số liệu |
|---|---|---|
| "Hybrid phát hiện được ATO/IP tấn công/kẻ tấn công mô phỏng hơn hẳn rule Tier 2 hiện tại" | **Có**, trên bộ RBA tổng hợp | 26,3% / 12,3% / 47-18% so với ≤ 1,6% |
| "Mô hình học từ kẻ tấn công đã biết bắt được **kiểu tấn công cùng họ chưa thấy**" | **Một phần**, chỉ với kẻ tấn công mô phỏng | giữ 30-91% recall (mục 2) |
| "AI phát hiện được **tấn công hoàn toàn mới** nhờ so sánh với bình thường" | **Không** | họ IP tấn công chưa thấy: 0,0-1,1% (LightGBM), ≤ 10,1% (kNN) |
| "AI hơn rule ở bài chiếm tài khoản thật" | **Không** trên RBA | luật `rare_asn` không học: 65,8%; hybrid 26,3% |
| "Mô hình dựa vào đường tắt/dấu vân tay của bộ mô phỏng" | **Không thấy** ở mức nhóm đặc trưng | mục 4.2 |
| "Hệ thống chống được kẻ tấn công Targeted" | **Chỉ khi nó đăng nhập sát lần trước**; sau > 30 ngày ≈ 6,5% | mục 6 |

Kết luận phù hợp với số liệu: hệ thống lai bắt các họ tấn công đã có nhãn hoặc đã mô phỏng tốt hơn hẳn luật cố định, cần huấn luyện lại khi có họ mới, không tuyên bố phát hiện kiểu mới; bộ phát hiện không nhãn chỉ là lưới an toàn yếu (vài phần trăm); luật hạ tầng (độ hiếm nhà mạng) là thành phần không thể thay bằng học máy trên dữ liệu này.

Đề xuất đưa ra cho bước chốt mô hình (quyết định cuối cùng ở [`ml-rba-evaluation.md#chot-mo-hinh`](ml-rba-evaluation.md#chot-mo-hinh)):
1. Dùng 92 ca ATO quá khứ làm tập chọn ngoài (giữ nguyên 38 ca tương lai để báo cáo cuối) để chọn nhóm đặc trưng cho từng thành phần: ablation gợi ý Isolation Forest bỏ nhóm `infra_ip` (tăng gần gấp đôi recall ATO), `gbm_attack_ip` bỏ `infra_ip`, `gbm_attacker_sim` chỉ dùng quan hệ với lịch sử. Quy tắc khi đó là "141 ca ATO không bao giờ dùng để chọn", nên việc đổi quy tắc cần được quyết định riêng.
2. Thêm luật "nhà mạng cực hiếm toàn cục" (lý do độc lập với ATO: đăng nhập thành công từ mạng chưa hề hoặc rất ít xuất hiện là tín hiệu kinh điển của xác thực dựa trên rủi ro), kèm ghi chú rằng đánh giá trên ATO của RBA là vòng tròn.
3. Luật hoặc ngân sách xác thực lại riêng cho tài khoản mới và cách lâu > 30 ngày: đây là vùng mô hình học yếu nhất.

### Tái lập

```bash
cd backend
venv\Scripts\python.exe -m ml.rba.holdout all --n-boot 200       # họ IP tấn công, biến thể đặc trưng, kiểu kẻ tấn công mô phỏng (~25 phút)
venv\Scripts\python.exe -m ml.rba.ablation all --n-boot 100      # ablation 3 mô hình (~35 phút); thêm `sim-extra` cho cấu hình bổ sung
venv\Scripts\python.exe -m ml.rba.errors                         # phân tích lỗi + giới hạn Targeted (~5 phút)
```
Kết quả JSON ở `backend/ml/artifacts/rba_mr7/` (không commit; sinh lại được). Mã: [`holdout.py`](../backend/ml/rba/holdout.py), [`ablation.py`](../backend/ml/rba/ablation.py), [`errors.py`](../backend/ml/rba/errors.py).

<a id="giai-thich"></a>

## Phần 5. Giải thích cảnh báo
Mã: [`explain.py`](../backend/ml/rba/explain.py) (SHAP, z-score, gộp yếu tố, viết câu, ngữ cảnh) · [`explain_eval.py`](../backend/ml/rba/explain_eval.py) (đo độ trung thực, bảng toàn cục, ví dụ, ngưỡng vận hành, độ trễ). Kiểm thử: `tests/test_rba_explain.py` (21), `tests/test_rba_explain_eval.py` (13), `tests/test_rba_audit.py` (thêm 2). Số liệu chạy trên giai đoạn test của bộ RBA tổng hợp ([`rba-data-card.md`](rba-data-card.md)); mục 1-8 chạy trên bản hybrid trước khi chốt (`python -m ml.rba.explain_eval all --hybrid hybrid`); sau khi chốt mô hình ([`ml-rba-evaluation.md#chot-mo-hinh`](ml-rba-evaluation.md#chot-mo-hinh)) các phép đo chính được lặp lại trên `hybrid_cp2` ở mục 9 (kết luận không đổi). Model card: [`model-card-rba.md`](model-card-rba.md).

### Tóm tắt

1. Mỗi cảnh báo có giải thích tối đa 3 yếu tố, mỗi yếu tố một câu ngắn, kèm so sánh "thường … → nay …" khi biết lịch sử tài khoản (ví dụ `quốc gia: thường NO → nay LV (hiếm 0.01%)`). Câu có độ dài trung vị 57-118 ký tự, dài nhất 151; không cảnh báo nào bị bỏ trống. Thành phần LightGBM dùng SHAP (TreeSHAP của LightGBM, trùng thư viện `shap` từng chữ số), thành phần không giám sát dùng z-score.
2. Giải thích trỏ đúng thứ mô hình dựa vào. Xoá (đưa về mức thường thấy) các yếu tố được nêu làm 99-100% cảnh báo biến mất, trong khi xoá cùng số yếu tố ngẫu nhiên chỉ làm mất 49-90%. Chỉ xoá yếu tố đứng đầu: 80-100% so với 25-50% ngẫu nhiên. Ở thành phần không giám sát giải thích theo từng cảnh báo còn tốt hơn bảng "yếu tố quan trọng toàn cục" (báo nhầm: 83% so với 45%); ở LightGBM hai cách bằng nhau vì các cảnh báo của cùng một thành phần khá giống nhau.
3. Ba yếu tố nêu ra là những yếu tố chủ đạo, không phải toàn bộ lý do. Chỉ giữ chúng (xoá mọi yếu tố khác) thì bộ phát hiện không giám sát còn khoảng 68% điểm và chỉ 0-16% cảnh báo còn tồn tại; `ip_tan_cong` còn 66% điểm (20-49% cảnh báo còn); riêng `chiem_tai_khoan` giữ ≥ 100% điểm (90-100% cảnh báo còn). Cảnh báo sát ngưỡng nên rất nhạy với phần điểm bị bỏ.
4. Giải thích làm lộ một điểm yếu của bộ mô phỏng kẻ tấn công (mục 6): thành phần `chiem_tai_khoan` dựa 73% vào "IP mới" và nhiều cảnh báo nêu tỉ lệ thất bại/lịch sử của IP. Kiểm định dấu vân tay có điều kiện (so đăng nhập giả với đăng nhập hợp lệ *cũng dùng IP mới*) cho AUC 0,67-0,72 ở nhóm IP và 0,67-0,71 ở nhóm độ hiếm, trong khi kiểm định tổng thể chỉ thấy ≈ 0,5. Kết quả trên kẻ tấn công mô phỏng vì vậy là cận trên; bằng chứng về ATO thật không đổi.
5. Ngưỡng vận hành (mục 5): 2,410 cho ~102 cảnh báo nhầm trên 10.000 đăng nhập hợp lệ thành công, 3,365 cho ~10. Độ chính xác của cảnh báo phụ thuộc gần như hoàn toàn vào tỉ lệ tấn công thật (0,26% khi 1 trên 10.000; 20,7% khi 1 trên 100), và siết ngưỡng từ 1% xuống 0,1% không làm cảnh báo chính xác hơn vì recall ATO tụt cùng tỉ lệ (26,3% → 2,6%).
6. Chi phí thấp: giải thích một cảnh báo mất ~3,6 ms (p50) / 22 ms (p95). Chỉ tính cho cảnh báo (~1% đăng nhập), làm ở tiến trình nền nên không chặn `/login`.

### 1. Cách giải thích hoạt động

#### 1.1 Hai phương pháp, tuỳ thành phần đã báo động

Hybrid báo động khi bất kỳ thành phần nào có xác suất đuôi nhỏ nhất ([`ensemble.py`](../backend/ml/rba/ensemble.py)); thành phần đó quyết định cách giải thích:

| Thành phần | Mô hình | Phương pháp | Đóng góp của một đặc trưng là |
|---|---|---|---|
| `ip_tan_cong`, `chiem_tai_khoan` | LightGBM có giám sát | **SHAP** (TreeSHAP: `predict(pred_contrib=True)`) | phần điểm log-odds đặc trưng đó cộng vào so với giá trị nền; tổng đóng góp + nền = điểm thô |
| `bat_thuong` (cùng kNN, Autoencoder) | Isolation Forest không giám sát | **z-score fallback** | số độ lệch chuẩn của đặc trưng so với đăng nhập bình thường của tập huấn luyện, trong đúng không gian mô hình nhìn thấy (log1p, chuẩn hoá), chỉ tính theo hướng đáng ngờ |

- SHAP kiểm chứng trên 2.000 dòng thật của `gbm_attack_ip`: tổng đóng góp + giá trị nền khớp điểm thô đến 7,5·10⁻¹⁵ và khớp `shap.TreeExplainer` với sai khác 0,0. Test dùng LightGBM nhỏ trên dữ liệu tổng hợp để tái kiểm tra hai điều đó ở mọi lần chạy. Dùng bản có sẵn của LightGBM để luồng realtime không phải nạp `shap`.
- z-score là phương án dự phòng vì Isolation Forest không có nhãn nên không có "đóng góp vào xác suất". Hướng đáng ngờ: mặc định *giá trị cao*; *ít lịch sử* (`u_n_attempts`, `u_n_success`, `u_age_days` thấp); *cả hai hướng* với 6 đặc trưng lưu lượng nhà mạng (ATO đến từ nhà mạng lưu lượng cực thấp, tấn công hàng loạt từ nhà mạng lưu lượng cực cao đều lạ). Bỏ `cur_success` (hằng số do cổng), `cur_device_code` (mã hạng mục) và `llr_sum` (tổng của đặc trưng khác).
- `llr_sum` là tổng của bảy `llr_*`: phần SHAP của nó được chia lại cho các `llr_*` theo tỉ lệ phần dương của từng `llr_*` (bản `llr_*` âm = quen thuộc, không nhận phần), để giải thích nói được "quốc gia lạ" thay vì "tổng thể lạ".

#### 1.2 Gộp 50 đặc trưng thành 9 yếu tố người đọc hiểu được

`new_country`, `llr_country`, `rare_country` cùng nói về quốc gia; nếu để nguyên, top-3 của một cảnh báo có thể toàn là quốc gia. Đóng góp SHAP được cộng dồn trong yếu tố (phép cộng giữ nguyên tổng), z-score lấy giá trị lớn nhất (các đặc trưng cùng yếu tố đo trùng nhau; đã thử thay bằng tổng, L2, tổng bình phương: kết quả tương đương trên cảnh báo `bat_thuong`, thăm dò một lần, không nằm trong mã).

| Yếu tố | Đặc trưng |
|---|---|
| quốc gia | `new_country`, `llr_country`, `rare_country`, `u_distinct_countries_7d` |
| nhà mạng | `new_asn`, `llr_asn`, `rare_asn` |
| IP | `new_ip`, `llr_ip`, `rare_ip`, `u_distinct_ips_24h` |
| thiết bị/trình duyệt | `cur_device_code` và 14 đặc trưng `new_*` / `llr_*` / `rare_*` của UA, trình duyệt, hệ điều hành, loại thiết bị |
| độ dày lịch sử tài khoản | `u_n_attempts`, `u_n_success`, `u_age_days` |
| nhịp đăng nhập | `u_secs_since_last`, `u_secs_since_last_success`, `u_attempts_1h`, `u_attempts_24h` |
| thất bại/dò mật khẩu | `cur_success`, `u_fail_streak`, `u_fails_24h` |
| hoạt động của IP | 7 đặc trưng `infra_ip` ([`rba-features.md`](rba-features.md)) |
| hoạt động của nhà mạng | 6 đặc trưng `infra_asn` |

Chọn yếu tố: lấy tối đa 3 yếu tố có điểm dương lớn nhất; bỏ yếu tố nhỏ, SHAP dưới 0,2 log-odds hoặc dưới 10% tổng phần dương; z-score dưới 1,5 độ lệch chuẩn. Ngưỡng là hằng số trong `explain.py`, không tinh chỉnh trên dữ liệu.

#### 1.3 Viết câu

Định dạng ngắn giống cảnh báo hiện tại (`lệch giờ 3.2h (+20đ), vị trí lạ (+30đ)`): các yếu tố cách nhau bằng `;`, số thập phân dùng dấu chấm như chuỗi cảnh báo hiện có. Mỗi yếu tố một câu, lấy từ đặc trưng đóng góp nhiều nhất trong yếu tố:

| Dạng | Ví dụ | Khi nào |
|---|---|---|
| thuộc tính mới + có ngữ cảnh | `quốc gia: thường NO → nay LV (hiếm 0.01%)` | biết giá trị quen thuộc của tài khoản |
| thuộc tính mới, không ngữ cảnh | `nhà mạng mới (hiếm <0.01%, thường 13%)` | tài khoản chưa có lịch sử hoặc chưa dựng được ngữ cảnh |
| hiếm nhưng không mới | `quốc gia ít gặp: 15% (thường 65%)` | "hiếm" khi dưới 5% đăng nhập thành công của cả hệ thống, "ít gặp" nếu trên |
| quen thuộc (mô hình vẫn coi là bằng chứng) | `nhà mạng quen thuộc với tài khoản` | SHAP dương nhưng giá trị thực ra quen, không được gọi là "lạ" |
| số đếm/tỉ lệ | `IP thử 35 tài khoản/24h (thường 0)` | "thường" = trung vị đăng nhập hợp lệ thành công ở train |
| khoảng cách | `cách lần thành công trước 45 ngày (thường 2 ngày)` | "thường" là trung vị khoảng cách **riêng của tài khoản** nếu có ngữ cảnh, không thì của dân số |

Ngữ cảnh (`Context`, [`explain.py`](../backend/ml/rba/explain.py)): từ các lần thành công của tài khoản *trước* đăng nhập đang xét lấy giá trị hay gặp nhất của quốc gia, nhà mạng, trình duyệt, hệ điều hành, loại thiết bị (bỏ số phiên bản) và trung vị khoảng cách giữa các lần thành công; so với giá trị lần này. Luồng realtime dựng nó từ `login_events` bằng cùng hàm `build_context`. Không có lịch sử thì câu chỉ có "mới"/"hiếm", không bịa "thường".

Giá trị thiếu có chủ đích (IP chưa có lượt thử nào khác trong 24h, tài khoản chưa từng thành công...) có câu riêng, không in `nan`.

### 2. Ví dụ trên ca thật của RBA

Ngưỡng hybrid 2,410 (FPR 1%), ba ca ở các phân vị 15/50/85% của điểm trong mỗi nhóm (không chọn ca đẹp). Cột phải dùng lịch sử tài khoản đọc từ dữ liệu gốc. Các ATO này là 3 trong 27 ATO bị báo (hybrid bỏ sót 103/130 ATO, xem [`ml-rba-evaluation.md#kieu-tan-cong-moi`](ml-rba-evaluation.md#kieu-tan-cong-moi)).

| Nhóm | Điểm | Loại | Giải thích (chỉ có đặc trưng) | Giải thích (thêm ngữ cảnh tài khoản) |
|---|---|---|---|---|
| ATO thật bị báo | 2.66 | đăng nhập bất thường (z-score) | nhà mạng mới (hiếm <0.01%, thường 13%); quốc gia mới (hiếm 0.04%, thường 65%); nhà mạng có 1 lượt thử/24h (thường 16k) | nhà mạng: thường AS500068 → nay AS505051 (hiếm <0.01%); quốc gia: thường NO → nay CL (hiếm 0.04%); nhà mạng có 1 lượt thử/24h (thường 16k) |
| ATO thật bị báo | 3.20 | đăng nhập bất thường (z-score) | quốc gia mới (hiếm 0.01%, thường 65%); nhà mạng mới (hiếm <0.01%, thường 13%); 5 IP khác nhau/24h (thường 0) | quốc gia: thường NO → nay LV (hiếm 0.01%); nhà mạng: thường AS207674 → nay AS61353 (hiếm <0.01%); 5 IP khác nhau/24h (thường 0) |
| ATO thật bị báo | 2.47 | đăng nhập bất thường (z-score) | nhà mạng mới (hiếm <0.01%, thường 13%); quốc gia mới (hiếm 0.12%, thường 65%); nhà mạng có 0 lượt thử/24h (thường 16k) | nhà mạng: thường AS29695 → nay AS3280 (hiếm <0.01%); quốc gia: thường NO → nay RO (hiếm 0.12%); nhà mạng có 0 lượt thử/24h (thường 16k) |
| IP tấn công bị báo | 3.02 | IP có hành vi tấn công hàng loạt (SHAP) | quốc gia mới; nhà mạng có 80% lượt thử thất bại (thường 36%); IP đã gặp 627 lần (thường 6) | quốc gia mới: US; nhà mạng có 80% lượt thử thất bại (thường 36%); IP đã gặp 627 lần (thường 6) |
| IP tấn công bị báo | 2.72 | IP có hành vi tấn công hàng loạt (SHAP) | quốc gia ít gặp: 15% (thường 65%); nhà mạng có 78% lượt thử thất bại (thường 36%); IP đã gặp 153 lần (thường 6) | quốc gia ít gặp US: 15% (thường 65%); nhà mạng có 78% lượt thử thất bại (thường 36%); IP đã gặp 153 lần (thường 6) |
| IP tấn công bị báo | 5.08 | IP có hành vi tấn công hàng loạt (SHAP) | nhà mạng có 78% lượt thử thất bại (thường 36%); quốc gia mới; IP đã gặp 689 lần (thường 6) | nhà mạng có 78% lượt thử thất bại (thường 36%); quốc gia mới: US; IP đã gặp 689 lần (thường 6) |
| Đăng nhập hợp lệ bị báo nhầm | 3.24 | nghi chiếm tài khoản (SHAP) | IP mới; cách lần thử trước 23 giây (thường 2 ngày); hệ điều hành mới | IP mới; cách lần thử trước 23 giây (thường 2 ngày); hệ điều hành: thường Mac OS X → nay iOS |
| Đăng nhập hợp lệ bị báo nhầm | 2.49 | nghi chiếm tài khoản (SHAP) | IP mới; cách lần thành công trước 8 phút (thường 3 ngày); trình duyệt lạ với tài khoản (hiếm 4.7%) | IP mới; cách lần thành công trước 8 phút (thường 3 ngày); trình duyệt lạ với tài khoản (hiếm 4.7%) |
| Đăng nhập hợp lệ bị báo nhầm | 2.72 | đăng nhập bất thường (z-score) | IP thử 154 tài khoản/24h (thường 0); nhà mạng dùng 2 IP/24h (thường 3036) | IP thử 154 tài khoản/24h (thường 0); nhà mạng dùng 2 IP/24h (thường 3036) |

Đọc các ví dụ:
- ATO thật: nhà mạng và quốc gia gần như chưa từng thấy (`<0.01%` đăng nhập thành công), nhà mạng gần như không có lưu lượng khác. Các ASN ≥ 500.000 (như `AS505051`) là giá trị nhân tạo do bộ dữ liệu sinh ra ([`rba-data-card.md`](rba-data-card.md)). Đây là chữ ký ATO của bộ dữ liệu tổng hợp (mục 4 và [`ml-rba-evaluation.md#kieu-tan-cong-moi`](ml-rba-evaluation.md#kieu-tan-cong-moi) mục 5.1), không nên đọc là "kẻ tấn công thật thường dùng nhà mạng hiếm".
- IP tấn công: đặc điểm của IP (nhà mạng có ~80% lượt thử thất bại, IP đã xuất hiện hàng trăm lần), không phải của tài khoản; nên ngữ cảnh chỉ thêm giá trị quốc gia.
- Báo nhầm: người dùng đổi thiết bị (Mac → iPhone) ở IP mới, một lần khác đăng nhập từ IP đã thử 154 tài khoản trong 24h (RBA có thể chứa tấn công chưa gắn nhãn nên một phần "báo nhầm" có thể là đúng). Giải thích giúp quản trị viên nhận ra kiểu báo nhầm trong vài giây, làm cơ sở cho vòng phản hồi ([`feedback-loop.md`](feedback-loop.md)).

### 3. Giải thích có trung thực không? Phép thử "xoá / giữ yếu tố"

Một giải thích đọc trôi chảy vẫn có thể sai. Phép thử ([`explain_eval.py`](../backend/ml/rba/explain_eval.py)): với các đăng nhập bị hybrid báo, đưa các yếu tố được chọn về mức thường thấy (trung vị đăng nhập hợp lệ ở train; `llr_sum` được tính lại từ các `llr_*`) rồi chấm lại đúng thành phần đã báo, không qua cổng. Ba cách chọn cùng số yếu tố mỗi cảnh báo:
- Giải thích: đúng các yếu tố nêu ra (tối đa 3);
- Ngẫu nhiên: bốc ngẫu nhiên trong 9 yếu tố, trung bình 5 lần bốc;
- Quan trọng toàn cục: những yếu tố có đóng góp trung bình cao nhất của thành phần đó, giống nhau cho mọi cảnh báo, giải thích từng ca chỉ có giá trị hơn một bảng chung nếu vượt được nhóm này.

Cảnh báo lấy ở giai đoạn test theo ngưỡng 2,410: 718 trên 5.709 dòng IP tấn công, 2.141 trên 5.911 kẻ tấn công mô phỏng, 27 trên 130 ATO thật (cả 141 ca trừ warm-up: lấy hết cho đủ mẫu, chỉ để đo giải thích, không để đo khả năng phát hiện), 667 trên 60.000 đăng nhập hợp lệ bốc ngẫu nhiên. Mỗi cảnh báo do thành phần có xác suất đuôi nhỏ nhất báo, nên một nhóm có thể gồm cảnh báo của nhiều thành phần; bảng chỉ liệt kê các cặp (nhóm, thành phần) có ít nhất một cảnh báo.

Xoá các yếu tố nêu ra → phần cảnh báo biến mất (cao = giải thích trỏ đúng thứ mô hình dựa vào)

| Nhóm cảnh báo | Thành phần | Số cảnh báo | Yếu tố/cảnh báo | Giải thích | Ngẫu nhiên | Quan trọng toàn cục |
|---|---|---|---|---|---|---|
| IP tấn công (test) | `ip_tan_cong` | 696 | 2,94 | **100%** | 80% | 100% |
| IP tấn công (test) | `chiem_tai_khoan` | 12 | 2,25 | **100%** | 58% | 100% |
| IP tấn công (test) | `bat_thuong` | 10 | 3,00 | **100%** | 82% | 100% |
| Kẻ tấn công mô phỏng (test) | `ip_tan_cong` | 5 | 2,80 | **100%** | 84% | 100% |
| Kẻ tấn công mô phỏng (test) | `chiem_tai_khoan` | 2.069 | 2,49 | **100%** | 49% | 100% |
| Kẻ tấn công mô phỏng (test) | `bat_thuong` | 67 | 2,94 | **100%** | 78% | 99% |
| ATO thật (cả 141 ca) | `chiem_tai_khoan` | 2 | 3,00 | **100%** | 60% | 100% |
| ATO thật (cả 141 ca) | `bat_thuong` | 25 | 3,00 | **100%** | 90% | 100% |
| Đăng nhập hợp lệ (test) | `ip_tan_cong` | 98 | 2,84 | **100%** | 81% | 100% |
| Đăng nhập hợp lệ (test) | `chiem_tai_khoan` | 233 | 2,30 | **100%** | 56% | 100% |
| Đăng nhập hợp lệ (test) | `bat_thuong` | 336 | 2,85 | **99%** | 72% | 97% |

Chỉ xoá yếu tố đứng đầu → phần cảnh báo biến mất

| Nhóm cảnh báo | Thành phần | Số cảnh báo | Yếu tố/cảnh báo | Giải thích | Ngẫu nhiên | Quan trọng toàn cục |
|---|---|---|---|---|---|---|
| IP tấn công (test) | `ip_tan_cong` | 696 | 2,94 | **100%** | 38% | 100% |
| IP tấn công (test) | `chiem_tai_khoan` | 12 | 2,25 | **100%** | 38% | 100% |
| IP tấn công (test) | `bat_thuong` | 10 | 3,00 | **90%** | 42% | 90% |
| Kẻ tấn công mô phỏng (test) | `ip_tan_cong` | 5 | 2,80 | **100%** | 36% | 100% |
| Kẻ tấn công mô phỏng (test) | `chiem_tai_khoan` | 2.069 | 2,49 | **100%** | 25% | 100% |
| Kẻ tấn công mô phỏng (test) | `bat_thuong` | 67 | 2,94 | **82%** | 37% | 73% |
| ATO thật (cả 141 ca) | `chiem_tai_khoan` | 2 | 3,00 | **100%** | 50% | 100% |
| ATO thật (cả 141 ca) | `bat_thuong` | 25 | 3,00 | **80%** | 34% | 72% |
| Đăng nhập hợp lệ (test) | `ip_tan_cong` | 98 | 2,84 | **100%** | 45% | 100% |
| Đăng nhập hợp lệ (test) | `chiem_tai_khoan` | 233 | 2,30 | **100%** | 35% | 100% |
| Đăng nhập hợp lệ (test) | `bat_thuong` | 336 | 2,85 | **83%** | 32% | 45% |

Chỉ giữ các yếu tố nêu ra (xoá mọi yếu tố còn lại) → phần cảnh báo còn

| Nhóm cảnh báo | Thành phần | Số cảnh báo | Yếu tố/cảnh báo | Giải thích | Ngẫu nhiên | Quan trọng toàn cục |
|---|---|---|---|---|---|---|
| IP tấn công (test) | `ip_tan_cong` | 696 | 2,94 | **49%** | 0% | 5% |
| IP tấn công (test) | `chiem_tai_khoan` | 12 | 2,25 | **92%** | 5% | 50% |
| IP tấn công (test) | `bat_thuong` | 10 | 3,00 | **0%** | 0% | 10% |
| Kẻ tấn công mô phỏng (test) | `ip_tan_cong` | 5 | 2,80 | **20%** | 0% | 0% |
| Kẻ tấn công mô phỏng (test) | `chiem_tai_khoan` | 2.069 | 2,49 | **93%** | 11% | 74% |
| Kẻ tấn công mô phỏng (test) | `bat_thuong` | 67 | 2,94 | **16%** | 1% | 10% |
| ATO thật (cả 141 ca) | `chiem_tai_khoan` | 2 | 3,00 | **100%** | 10% | 50% |
| ATO thật (cả 141 ca) | `bat_thuong` | 25 | 3,00 | **0%** | 0% | 0% |
| Đăng nhập hợp lệ (test) | `ip_tan_cong` | 98 | 2,84 | **23%** | 0% | 1% |
| Đăng nhập hợp lệ (test) | `chiem_tai_khoan` | 233 | 2,30 | **90%** | 8% | 60% |
| Đăng nhập hợp lệ (test) | `bat_thuong` | 336 | 2,85 | **10%** | 1% | 1% |

Chỉ giữ các yếu tố nêu ra → điểm còn lại so với điểm gốc (điểm cảnh báo sát ngưỡng nên phép thử trên khắt khe hơn)

| Nhóm cảnh báo | Thành phần | Số cảnh báo | Yếu tố/cảnh báo | Giải thích | Ngẫu nhiên | Quan trọng toàn cục |
|---|---|---|---|---|---|---|
| IP tấn công (test) | `ip_tan_cong` | 696 | 2,94 | **66%** | 16% | 37% |
| IP tấn công (test) | `chiem_tai_khoan` | 12 | 2,25 | **125%** | 26% | 103% |
| IP tấn công (test) | `bat_thuong` | 10 | 3,00 | **66%** | 32% | 62% |
| Kẻ tấn công mô phỏng (test) | `ip_tan_cong` | 5 | 2,80 | **67%** | 16% | 39% |
| Kẻ tấn công mô phỏng (test) | `chiem_tai_khoan` | 2.069 | 2,49 | **104%** | 25% | 87% |
| Kẻ tấn công mô phỏng (test) | `bat_thuong` | 67 | 2,94 | **69%** | 29% | 58% |
| ATO thật (cả 141 ca) | `chiem_tai_khoan` | 2 | 3,00 | **128%** | 29% | 78% |
| ATO thật (cả 141 ca) | `bat_thuong` | 25 | 3,00 | **68%** | 32% | 70% |
| Đăng nhập hợp lệ (test) | `ip_tan_cong` | 98 | 2,84 | **69%** | 21% | 43% |
| Đăng nhập hợp lệ (test) | `chiem_tai_khoan` | 233 | 2,30 | **113%** | 29% | 94% |
| Đăng nhập hợp lệ (test) | `bat_thuong` | 336 | 2,85 | **68%** | 31% | 56% |

Nhận xét:

- Cần thiết: đạt. Xoá yếu tố nêu ra làm mất 99-100% cảnh báo (ngẫu nhiên 49-90%: cảnh báo sát ngưỡng nên xoá bất kỳ 3 trong 9 yếu tố đã làm mất nhiều; đó là lý do phải có dòng "chỉ xoá yếu tố đứng đầu", nơi ngẫu nhiên chỉ còn 25-50% và giải thích vẫn 80-100%).
- Giải thích từng ca so với bảng toàn cục. Ở `bat_thuong` (cảnh báo đa dạng): 83% so với 45% ở báo nhầm, 80% so với 72% ở ATO, 82% so với 73% ở kẻ tấn công mô phỏng, z-score theo từng ca có giá trị. Ở hai LightGBM: bằng nhau (100%), vì cảnh báo của một thành phần gần như luôn do cùng vài yếu tố (`chiem_tai_khoan` luôn có "IP").
- Đủ: chỉ đạt ở `chiem_tai_khoan`. Chỉ giữ các yếu tố nêu ra: `chiem_tai_khoan` còn 90-100% cảnh báo (giữ ≥ 100% điểm; > 100% nghĩa là các yếu tố bị bỏ đang *kéo điểm xuống*, đúng ngữ nghĩa SHAP), hơn hẳn ngẫu nhiên 5-11% và toàn cục 50-74%. `ip_tan_cong` chỉ còn 20-49% và `bat_thuong` 0-16% cảnh báo, dù giữ được khoảng 2/3 điểm. Bằng chứng của hai thành phần này trải trên nhiều yếu tố nhỏ: thăm dò một lần với top-5 thay top-3 cho `bat_thuong` (không nằm trong mã) thì còn 51-60% cảnh báo và 83-89% điểm. Ba yếu tố nêu ra là phần chủ đạo, không phải toàn bộ.
- Không có cảnh báo nào không có yếu tố nào (`empty` = 0 ở mọi nhóm).

Độ dài câu giải thích (ký tự; thiết kế: tối đa 3 yếu tố, mỗi yếu tố một câu ngắn; cảnh báo hiện tại như `lệch giờ 3.2h (+20đ), vị trí lạ (+30đ)` dài khoảng 40-75 ký tự):

| Nhóm cảnh báo | Số cảnh báo | Độ dài trung vị (ký tự) | p95 | Dài nhất | Không có yếu tố nào |
|---|---|---|---|---|---|
| IP tấn công (test) | 718 | 110 | 114 | 145 | 0 |
| Kẻ tấn công mô phỏng (test) | 2.141 | 57 | 100 | 148 | 0 |
| ATO thật (cả 141 ca) | 27 | 118 | 145 | 145 | 0 |
| Đăng nhập hợp lệ (test) | 667 | 91 | 140 | 151 | 0 |

### 4. Mô hình dựa vào điều gì

Yếu tố hay đứng trong giải thích (phần cảnh báo có yếu tố đó trong top-3):

| Nhóm cảnh báo | Thành phần | Yếu tố hay đứng trong giải thích (phần cảnh báo có yếu tố đó) |
|---|---|---|
| IP tấn công (test) | `bat_thuong` (10) | quốc gia 70%, hoạt động của nhà mạng 70%, thiết bị/trình duyệt 60%, nhà mạng 40%, nhịp đăng nhập 20% |
| IP tấn công (test) | `chiem_tai_khoan` (12) | IP 100%, thiết bị/trình duyệt 58%, nhịp đăng nhập 50%, hoạt động của IP 17% |
| IP tấn công (test) | `ip_tan_cong` (696) | hoạt động của nhà mạng 100%, quốc gia 69%, hoạt động của IP 60%, nhà mạng 38%, IP 28% |
| Kẻ tấn công mô phỏng (test) | `bat_thuong` (67) | hoạt động của nhà mạng 84%, thiết bị/trình duyệt 60%, nhà mạng 48%, quốc gia 43%, hoạt động của IP 36% |
| Kẻ tấn công mô phỏng (test) | `chiem_tai_khoan` (2.069) | IP 100%, thiết bị/trình duyệt 68%, nhịp đăng nhập 37%, hoạt động của IP 27%, quốc gia 15% |
| Kẻ tấn công mô phỏng (test) | `ip_tan_cong` (5) | hoạt động của nhà mạng 100%, quốc gia 60%, hoạt động của IP 60%, nhà mạng 40%, IP 20% |
| ATO thật (cả 141 ca) | `bat_thuong` (25) | quốc gia 96%, nhà mạng 96%, hoạt động của nhà mạng 92%, nhịp đăng nhập 8%, thiết bị/trình duyệt 4% |
| ATO thật (cả 141 ca) | `chiem_tai_khoan` (2) | IP 100%, thiết bị/trình duyệt 100%, hoạt động của IP 50%, quốc gia 50% |
| Đăng nhập hợp lệ (test) | `bat_thuong` (336) | hoạt động của nhà mạng 67%, quốc gia 55%, thiết bị/trình duyệt 44%, hoạt động của IP 43%, nhà mạng 33% |
| Đăng nhập hợp lệ (test) | `chiem_tai_khoan` (233) | IP 100%, thiết bị/trình duyệt 61%, nhịp đăng nhập 37%, hoạt động của IP 26%, quốc gia 3% |
| Đăng nhập hợp lệ (test) | `ip_tan_cong` (98) | hoạt động của nhà mạng 100%, quốc gia 64%, hoạt động của IP 61%, nhà mạng 36%, IP 22% |

SHAP toàn cục của hai LightGBM (đóng góp tuyệt đối trung bình theo yếu tố; `ip_tan_cong` trên 30.000 đăng nhập test bốc ngẫu nhiên có trọng số dân số, `chiem_tai_khoan` trên đăng nhập hợp lệ có lịch sử cộng kẻ tấn công mô phỏng):

`ip_tan_cong`: đóng góp SHAP tuyệt đối trung bình theo yếu tố:

| Yếu tố | Đóng góp trung bình (log-odds) | Tỉ trọng | Phần đăng nhập mà yếu tố đẩy điểm lên |
|---|---|---|---|
| quốc gia | 0,545 | 37,4% | 33,1% |
| hoạt động của nhà mạng | 0,458 | 31,5% | 35,8% |
| hoạt động của IP | 0,197 | 13,5% | 21,0% |
| IP | 0,142 | 9,7% | 47,9% |
| nhà mạng | 0,080 | 5,5% | 17,3% |
| thiết bị/trình duyệt | 0,022 | 1,5% | 51,3% |
| thất bại/dò mật khẩu | 0,005 | 0,4% | 27,4% |
| độ dày lịch sử tài khoản | 0,004 | 0,3% | 56,7% |
| nhịp đăng nhập | 0,002 | 0,2% | 39,2% |

`chiem_tai_khoan`: đóng góp SHAP tuyệt đối trung bình theo yếu tố:

| Yếu tố | Đóng góp trung bình (log-odds) | Tỉ trọng | Phần đăng nhập mà yếu tố đẩy điểm lên |
|---|---|---|---|
| IP | 3,253 | 72,9% | 48,6% |
| nhịp đăng nhập | 0,310 | 6,9% | 38,5% |
| thiết bị/trình duyệt | 0,246 | 5,5% | 60,6% |
| hoạt động của IP | 0,224 | 5,0% | 57,9% |
| nhà mạng | 0,158 | 3,5% | 40,8% |
| hoạt động của nhà mạng | 0,098 | 2,2% | 52,4% |
| quốc gia | 0,082 | 1,8% | 76,2% |
| độ dày lịch sử tài khoản | 0,061 | 1,4% | 72,9% |
| thất bại/dò mật khẩu | 0,029 | 0,7% | 89,6% |


Nhận xét:

- `ip_tan_cong` dựa chủ yếu vào quốc gia (37%) và hoạt động của nhà mạng (32%: tỉ lệ thất bại, số IP khác nhau), rồi hoạt động của IP (14%). Khớp mục 4.1 của [`ml-rba-evaluation.md#kieu-tan-cong-moi`](ml-rba-evaluation.md#kieu-tan-cong-moi) (nhóm độ hiếm đứng một mình còn hơn cả 50 đặc trưng).
- `chiem_tai_khoan` dựa 73% vào "IP" (`new_ip`, `llr_ip`), phần còn lại rải đều (nhịp 7%, thiết bị 5,5%, hoạt động IP 5%). Nghĩa là về thực chất mô hình này là "IP mới, ở khoảng cách ngắn từ lần thành công trước, cộng vài tương tác", đúng kết luận từ ablation ([`ml-rba-evaluation.md#kieu-tan-cong-moi`](ml-rba-evaluation.md#kieu-tan-cong-moi) mục 4.2).
- ATO thật bị bộ không giám sát bắt hầu hết qua quốc gia hiếm + nhà mạng hiếm + nhà mạng ít lưu lượng (96% / 96% / 92% số ca), không qua thiết bị hay nhịp: đây là chữ ký nhân tạo của bộ dữ liệu, không phải bằng chứng cho khả năng tổng quát ngoài đời.

### 5. Ngưỡng vận hành, cảnh báo nhầm và độ chính xác của cảnh báo

Ngưỡng chọn chỉ trên đăng nhập hợp lệ thành công của val, chuyển nguyên sang test và late (không chọn lại). Hai mức cố định:

| FPR mục tiêu (val) | Ngưỡng | FPR thực tế val / test / late | Cảnh báo nhầm / 10 nghìn đăng nhập | Recall ATO thật tương lai (38) | Recall IP tấn công (test) | Recall mô phỏng naive | Recall mô phỏng vpn | Recall mô phỏng targeted |
|---|---|---|---|---|---|---|---|---|
| 1,0% | 2,410 | 1,00% / 1,02% / 0,93% | 102 | 26,3% | 12,0% | 48,9% | 39,7% | 19,4% |
| 0,1% | 3,365 | 0,10% / 0,10% / 0,11% | 10 | 2,6% | 3,9% | 27,0% | 17,7% | 6,2% |

Độ chính xác của cảnh báo (phần cảnh báo là tấn công thật) theo tỉ lệ tấn công giả định trong số đăng nhập thành công, dùng recall ATO thật tương lai:

| Tỉ lệ tấn công | FPR 1,0% | FPR 0,1% |
|---|---|---|
| 1 trên 10.000 | 0,26% | 0,25% |
| 1 trên 1.000 | 2,53% | 2,48% |
| 1 trên 100 | 20,74% | 20,44% |

- Số liệu là FPR trên đăng nhập hợp lệ thành công (khớp thứ mà quản trị viên thấy: cảnh báo nhầm trên mỗi 10.000 lần đăng nhập thành công). Recall ở đây lấy theo ngưỡng chuyển từ val nên hơi khác con số (26,3 / 12,3 / 47,1 / 37,2 / 17,8%) vốn dùng ngưỡng chọn trên chính âm tính của test.
- Ngưỡng chuyển sang test/late tốt: FPR thực tế 1,00% / 1,02% / 0,93% (val / test / late) cho mục tiêu 1%, và 0,10% / 0,10% / 0,11% cho mục tiêu 0,1%.
- Độ chính xác của cảnh báo là vấn đề của tỉ lệ nền, không của mô hình. Ở FPR 1% và recall ATO 26,3%: cứ 10.000 lần đăng nhập có 1 lần là chiếm tài khoản thì chỉ 0,26% cảnh báo là thật. Bộ RBA có 141 ATO trên 31 triệu dòng (0,0005%), nên trên chính dữ liệu này độ chính xác còn thấp hơn nhiều; số ở bảng chỉ là các kịch bản giả định để thấy quy mô.
- Siết ngưỡng xuống 0,1% không cải thiện độ chính xác (0,25% so với 0,26%) vì recall ATO cũng tụt cùng 10 lần: điểm hybrid của ATO tập trung sát ngưỡng 1%, không nằm xa phía trên. Muốn ít cảnh báo nhầm hơn mà không mất recall phải cải thiện *mô hình* (tách tốt hơn), không phải nâng ngưỡng.
- Hai mức ngưỡng là đầu vào của chính sách hành động (cho qua / cảnh báo / xác thực thêm / khoá tạm): mức 1% hợp với "cảnh báo hoặc xác thực thêm" (~102 lần/10.000), mức 0,1% mới hợp với hành động mạnh hơn (~10 lần/10.000). Không được khoá tài khoản tự động chỉ dựa vào một điểm mô hình (xem [`model-card-rba.md`](model-card-rba.md) mục 1).

### 6. Điều giải thích làm lộ ra: dấu vân tay "có điều kiện" của kẻ tấn công mô phỏng

Đọc SHAP toàn cục thấy `chiem_tai_khoan` dựa 73% vào IP, và trong 15-25% cảnh báo trên kẻ tấn công mô phỏng có câu kiểu `IP có 0% lượt thử thất bại (thường 33%)`, không phải điều một quản trị viên coi là đáng ngờ. Hỏi lại "kẻ tấn công mô phỏng có khác đăng nhập thật ở IP không?":

- Kiểm định tổng thể: không. So với *mọi* đăng nhập hợp lệ có lịch sử, các nhóm hạ tầng và độ hiếm cho AUC ≈ 0,5.
- Nhưng kẻ tấn công mô phỏng luôn dùng IP mới với tài khoản, còn chỉ ~41% đăng nhập hợp lệ như vậy. Trong số đăng nhập dùng IP mới, IP của kẻ tấn công (mượn từ đăng nhập thật của người khác) có lịch sử hoạt động nhiều hơn: có ít nhất một lượt thử khác trong 24h ở 39-45% đăng nhập giả so với 29% đăng nhập hợp lệ; và tỉ lệ thất bại của IP đúng bằng 0% ở 18-21% đăng nhập giả so với 7% đăng nhập hợp lệ.
- Kiểm định có điều kiện (`python -m ml.rba.audit conditional`, bổ sung ở bước này): so đăng nhập giả với đăng nhập hợp lệ cũng dùng IP mới, cùng giai đoạn, chấm trên user chưa dùng khi học:

AUC (recall ở FPR 1%), giai đoạn test; cột `n` = số đăng nhập giả có IP mới:

| Kiểu | n | `cur` | `history` | `rhythm` | `rarity` | `infra_ip` | `infra_asn` | `novelty` | `freeman` | tất cả |
|---|---|---|---|---|---|---|---|---|---|---|
| naive | 2.000 | 0,550 (0,5%) | 0,594 (3,5%) | 0,653 (9,7%) | 0,695 (7,9%) | 0,719 (12,9%) | 0,574 (2,5%) | 0,819 (22,5%) | 0,868 (29,9%) | 0,926 (45,7%) |
| vpn | 1.989 | 0,556 (0,0%) | 0,586 (3,8%) | 0,670 (10,0%) | 0,671 (8,4%) | 0,675 (10,4%) | 0,573 (1,7%) | 0,786 (4,2%) | 0,853 (17,7%) | 0,916 (35,6%) |
| targeted | 1.893 | 0,545 (0,0%) | 0,570 (3,6%) | 0,651 (8,2%) | 0,690 (7,1%) | 0,674 (10,2%) | 0,590 (2,0%) | 0,635 (0,0%) | 0,657 (6,6%) | 0,806 (22,7%) |

Cùng phép thử ở ba giai đoạn (AUC; recall ở FPR 1% trong ngoặc):

| Kiểu | `infra_ip` train | val | test | `rarity` train | val | test |
|---|---|---|---|---|---|---|
| naive | 0,714 (16,3%) | 0,685 (13,2%) | 0,719 (12,9%) | 0,707 (8,1%) | 0,676 (5,5%) | 0,695 (7,9%) |
| vpn | 0,687 (11,4%) | 0,681 (7,2%) | 0,675 (10,4%) | 0,698 (7,0%) | 0,691 (5,4%) | 0,671 (8,4%) |
| targeted | 0,678 (10,4%) | 0,677 (10,4%) | 0,674 (10,2%) | 0,713 (7,2%) | 0,697 (7,3%) | 0,690 (7,1%) |

  Tiêu chí (AUC ≥ 0,6 hoặc recall ≥ 10% = còn dấu vân tay) không đạt ở `infra_ip` và `rarity` (đặc trưng chính: `ip_prior_attempts_all`, `ip_fail_ratio_24h`, `rare_ip`), ở cả train, val và test (AUC 0,67-0,72). `rhythm` (0,64-0,68) phần lớn là tương tác thật "IP mới × khoảng cách ngắn" ([`ml-rba-evaluation.md#khung-danh-gia`](ml-rba-evaluation.md#khung-danh-gia) mục 5.3). Kiểm định tổng thể bỏ sót vì gộp đăng nhập dùng IP mới với 59% đăng nhập không dùng IP mới.
- Ảnh hưởng đến kết quả: ablation của mô hình `gbm_attacker_sim` đứng riêng (FPR 1%, Naive / VPN / Targeted): tất cả đặc trưng 59,1 / 50,9 / 28,5%; bỏ nhóm `infra_ip` 52,7 / 44,2 / 21,6%; bỏ thêm `rarity` và `infra_asn` 47,3 / 39,4 / 16,1%; chỉ giữ các nhóm quan hệ với lịch sử tài khoản 47,7 / 37,7 / 16,2%. Nghĩa là tối đa khoảng 6-12 điểm (11-43% tương đối) recall trên kẻ tấn công mô phỏng có thể do "nhận ra IP mượn". Recall trên ATO thật của mô hình này vốn 0% nên số ATO của hybrid không bị ảnh hưởng.
- Nguyên nhân gốc (chưa sửa): IP kẻ tấn công lấy từ đăng nhập thật của người khác (lần đầu sau thời điểm gốc), đã sửa nhiều lỗi trước bằng cách này nhưng phân phối "lịch sử của IP" vẫn khác phân phối của IP *mới thật* của người dùng hợp lệ. Cách sửa theo nguyên tắc: chỉ mượn IP từ các đăng nhập mà chính chủ của chúng cũng đang dùng IP mới (để phân phối hạ tầng khớp với đăng nhập hợp lệ dùng IP mới), rồi sinh lại, huấn luyện lại và đo lại các kết quả trước. Việc này chưa làm và được đưa ra quyết định ở bước chốt mô hình ([`ml-rba-evaluation.md#chot-mo-hinh`](ml-rba-evaluation.md#chot-mo-hinh)); trong lúc chưa làm, mọi con số trên kẻ tấn công mô phỏng đọc là cận trên.

### 7. Giới hạn và những điều không được kết luận

1. Giải thích mô tả điều mô hình dựa vào, không phải nguyên nhân thật của cuộc tấn công. Không viết "kẻ tấn công dùng nhà mạng hiếm" mà chỉ "nhà mạng hiếm" là yếu tố chính của điểm.
2. Ba yếu tố không phải toàn bộ lý do (mục 3, phép thử "chỉ giữ"): đúng nhất với `chiem_tai_khoan`, chỉ khoảng 2/3 điểm với hai thành phần còn lại.
3. Độ trung thực đo trên đúng các mô hình và dữ liệu tổng hợp này; nếu đổi mô hình hoặc tập đặc trưng phải chạy lại `python -m ml.rba.explain_eval faithfulness`.
4. z-score dự phòng không phải "đóng góp vào xác suất": hai đặc trưng cùng lệch không cộng dồn được như SHAP; chỉ dùng để xếp thứ tự và nêu giá trị so với mức thường thấy.
5. "Thường" là trung vị của cả dân số (đăng nhập hợp lệ thành công ở train) khi không có ngữ cảnh riêng, không phải mức thường của tài khoản đó.
6. Ngữ cảnh chỉ đến từ lần đăng nhập thành công; tài khoản mới (35% ATO trong bộ dữ liệu) không có "thường".
7. Ở bước này, ngữ cảnh chưa được kiểm chứng trên luồng đăng nhập: mới dùng dữ liệu RBA đọc từ tệp gốc; việc nối với `login_events` được làm
   ở bước tích hợp ([`architecture-history.md#tich-hop`](architecture-history.md#tich-hop)) và cần test riêng độ khớp.
8. Kết quả trên kẻ tấn công mô phỏng là cận trên (mục 6); bằng chứng ngoài duy nhất vẫn là 38 ATO tương lai của bộ dữ liệu.
9. Chưa đo giải thích với người đọc thật (độ hiểu, tốc độ xử lý cảnh báo): thí nghiệm này cần quản trị viên, không làm được trên dữ liệu tổng hợp.

### 8. Tái lập

```bash
cd backend
venv\Scripts\python.exe -m ml.rba.explain_eval all --hybrid hybrid    # mục 1-8 (hybrid, ~3 phút); ghi ml/artifacts/rba_mr8/*.json và ml/artifacts/rba/explain_reference.json
venv\Scripts\python.exe -m ml.rba.explain_eval all                    # mục 9 (hybrid chốt, mặc định); ghi ml/artifacts/rba_cp2/explain/*.json
venv\Scripts\python.exe -m ml.rba.explain_eval faithfulness           # riêng phép thử xoá/giữ yếu tố
venv\Scripts\python.exe -m ml.rba.audit conditional        # kiểm định dấu vân tay có điều kiện (thêm `trainval` để chạy train, val)
venv\Scripts\python.exe -m pytest tests/test_rba_explain.py tests/test_rba_explain_eval.py tests/test_rba_audit.py
```

`ExplainReference` (mức "thường thấy") lưu ở `ml/artifacts/rba/explain_reference.json` kèm chữ ký danh sách đặc trưng (`feature_signature()`, hiện `2e54756a441c`, phiên bản đặc trưng `v2`); nạp lại sẽ báo lỗi nếu danh sách đặc trưng đã đổi.

### 9. Sau khi chốt mô hình: giải thích trên mô hình chốt `hybrid_cp2`

Cùng phép đo, cùng mã, chạy lại trên `hybrid_cp2` (`gbm_attack_ip` + `gbm_attacker_sim_cp2` 28 đặc trưng + `isolation_forest_cp2` 43 đặc trưng). Cảnh báo lấy ở test theo ngưỡng 2,391: 723 trên 5.709 dòng IP tấn công, 1.454 trên 5.911 kẻ tấn công mô phỏng, 38 trên 130 ATO thật, 609 trên 60.000 đăng nhập hợp lệ bốc ngẫu nhiên. Phép thử xoá/giữ yếu tố chỉ chọn trong các yếu tố mà thành phần thật sự có đặc trưng (thành phần đã bỏ nhóm đặc trưng không bị "xoá" một yếu tố nó không dùng). Cột: GT giải thích, NN ngẫu nhiên, TC quan trọng toàn cục.

| Nhóm cảnh báo | Thành phần | Số cảnh báo | Xoá cả k yếu tố → mất cảnh báo (GT / NN) | Chỉ xoá yếu tố đầu → mất cảnh báo (GT / NN / TC) | Chỉ giữ k yếu tố → còn cảnh báo (GT / NN) | Điểm còn lại (GT) |
|---|---|---|---|---|---|---|
| IP tấn công (test) | `ip_tan_cong` | 697 | **100%** / 79% | **100%** / 39% / 100% | **49%** / 1% | 66% |
| IP tấn công (test) | `chiem_tai_khoan` | 13 | **100%** / 74% | **100%** / 43% / 100% | **69%** / 2% | 103% |
| IP tấn công (test) | `bat_thuong` | 13 | **100%** / 95% | **100%** / 52% / 85% | **0%** / 0% | 71% |
| Kẻ tấn công mô phỏng (test) | `ip_tan_cong` | 6 | **100%** / 90% | **100%** / 40% / 100% | **17%** / 0% | 66% |
| Kẻ tấn công mô phỏng (test) | `chiem_tai_khoan` | 1.399 | **100%** / 71% | **100%** / 35% / 100% | **84%** / 7% | 92% |
| Kẻ tấn công mô phỏng (test) | `bat_thuong` | 49 | **100%** / 78% | **78%** / 40% / 76% | **20%** / 2% | 69% |
| ATO thật (cả 141 ca) | `chiem_tai_khoan` | 5 | **100%** / 84% | **100%** / 32% / 100% | **100%** / 0% | 96% |
| ATO thật (cả 141 ca) | `bat_thuong` | 33 | **100%** / 88% | **67%** / 30% / 36% | **0%** / 0% | 66% |
| Đăng nhập hợp lệ (test) | `ip_tan_cong` | 99 | **100%** / 82% | **100%** / 42% / 100% | **25%** / 1% | 69% |
| Đăng nhập hợp lệ (test) | `chiem_tai_khoan` | 216 | **100%** / 77% | **100%** / 40% / 100% | **66%** / 5% | 94% |
| Đăng nhập hợp lệ (test) | `bat_thuong` | 294 | **100%** / 81% | **78%** / 35% / 56% | **15%** / 2% | 68% |

- Cần thiết: vẫn đạt. Xoá các yếu tố nêu ra làm mất 99-100% cảnh báo (ngẫu nhiên 71-95%); chỉ xoá yếu tố đứng đầu: 100% ở hai LightGBM, 67-100% ở Isolation Forest (ngẫu nhiên 30-52%, toàn cục 36-85%), z-score theo từng ca vẫn hơn bảng toàn cục ở cảnh báo đa dạng (ATO 67% so với 36%, báo nhầm 78% so với 56%).
- Đủ: vẫn không đạt. `ip_tan_cong` còn 17-49% cảnh báo khi chỉ giữ ba yếu tố (còn ~2/3 điểm), `bat_thuong` 0-20% (~2/3 điểm). `chiem_tai_khoan` giờ dùng 28 đặc trưng nên chỉ còn 66-100% cảnh báo (điểm còn 92-103%), thấp hơn bản trước (90-100%) vì có ít yếu tố hơn để gộp. Kết luận cũ giữ nguyên: ba yếu tố là phần chủ đạo, không phải toàn bộ.
- Yếu tố hay đứng đầu: `chiem_tai_khoan` luôn có "IP" (100%), rồi thiết bị/trình duyệt (62-81%) và nhịp (56-62%); ATO thật bị Isolation Forest bắt qua quốc gia (97%), nhà mạng (94%) và hoạt động của nhà mạng (94%), không đổi so với bản trước.

Độ dài câu giải thích (ký tự):

| Nhóm cảnh báo | Số cảnh báo | Độ dài trung vị (ký tự) | p95 | Dài nhất | Không có yếu tố nào |
|---|---|---|---|---|---|
| IP tấn công (test) | 723 | 110 | 114 | 145 | 0 |
| Kẻ tấn công mô phỏng (test) | 1.454 | 57 | 96 | 147 | 0 |
| ATO thật (cả 141 ca) | 38 | 118 | 145 | 145 | 0 |
| Đăng nhập hợp lệ (test) | 609 | 96 | 143 | 147 | 0 |

Độ trễ giải thích từng cảnh báo một (150 cảnh báo): 4,5 ms (p50) / 9,8 ms (p95) cho phần giải thích, 55,6 ms (p50) / 63,6 ms (p95) gồm cả chấm điểm lại ba thành phần.

Ngưỡng vận hành, độ chính xác cảnh báo theo tỉ lệ tấn công và so trước/sau: [`ml-rba-evaluation.md#chot-mo-hinh`](ml-rba-evaluation.md#chot-mo-hinh) mục 6.

<a id="chot-mo-hinh"></a>

## Phần 6. Chốt mô hình `hybrid_cp2`
Mã: [`selection.py`](../backend/ml/rba/selection.py) · kiểm thử: `tests/test_rba_selection.py` (12). Khác với báo cáo giải thích cảnh báo ([`ml-rba-evaluation.md#giai-thich`](ml-rba-evaluation.md#giai-thich)) vốn chỉ giải thích mô hình mà không thay đổi nó, tài
liệu này mô tả việc đổi mô hình theo các quyết định D1, D2 và D3 ở bước chốt mô hình. Số liệu chạy trên bộ RBA tổng hợp ([`rba-data-card.md`](rba-data-card.md)), giai đoạn test, trọng số dân số, trừ khi ghi khác. Bản trước được giữ nguyên dưới tên cũ (`hybrid`, `gbm_attacker_sim`, `isolation_forest`) để so trước/sau; bản chốt có hậu tố `_cp2`.

### Tóm tắt

1. Hybrid chốt (`hybrid_cp2`) gồm `gbm_attack_ip` (bản trước, 50 đặc trưng), `gbm_attacker_sim_cp2` (28 đặc trưng quan hệ với lịch sử tài khoản) và `isolation_forest_cp2` (43 đặc trưng, bỏ nhóm `infra_ip`). Ngưỡng vận hành mới 2,391 (báo nhầm 1%) và 3,345 (0,1%).
2. Bắt ATO thật tốt hơn: recall ở FPR 1% trên 38 ATO tương lai 26,3% [13-39] → 36,8% [21-51], trên cả 130 ATO 23,8% → 31,5%, ROC-AUC 0,923 → 0,934. Khoảng tin cậy còn chồng nhau (chỉ 38 ca): đây là hướng cải thiện có căn cứ, chưa phải khác biệt được chứng minh.
3. Bắt kẻ tấn công mô phỏng kém hơn, đúng như dự kiến: 47,1 / 37,2 / 17,8% → 36,4 / 27,0 / 8,4% (Naive / VPN / Targeted). Đó là phần recall trước đây nhờ "nhận ra IP mượn" (kiểm định có điều kiện, [`ml-rba-evaluation.md#giai-thich`](ml-rba-evaluation.md#giai-thich) mục 6); số mới sát thực tế hơn nhưng vẫn là cận trên cho kẻ tấn công thật.
4. IP tấn công không đổi: 12,3% → 12,4% (test), 7,3% → 7,2% (late), vì đề xuất bỏ nhóm `infra_asn` khỏi `gbm_attack_ip` (chọn trên val, PR-AUC +0,007) bị phủ quyết theo `late`: recall ở giai đoạn trôi phân phối tụt 11,1% → 6,5% nên giữ bản trước. Quy tắc phủ quyết được thêm sau khi đã thấy kết quả; bản ứng viên vẫn lưu (`gbm_attack_ip_cp2`) để đảo lại nếu muốn.
5. Độ chính xác cảnh báo ở mức nghiêm ngặt 0,1% tốt hơn: 0,74% (trước 0,25%) nếu tấn công chiếm 1 trên 10.000 đăng nhập, vì recall ATO ở mức này tăng gần gấp ba (2,6% → 7,9%).
6. Hai điều không được bỏ qua: (a) 38 ATO tương lai đã bị xem (ablation Isolation Forest), nên chúng xác nhận chứ không "trong sạch"; việc chọn nhóm đặc trưng dùng 92 ca quá khứ và cho cùng hướng cải thiện (35,9% → 51,1%). (b) ATO của RBA đến từ nhà mạng/quốc gia hiếm một cách nhân tạo: chọn đặc trưng để bắt ATO của bộ dữ liệu này thiên về nhóm phát hiện độ hiếm; đúng cho dữ liệu này, chưa chắc ngoài đời.

### 1. Ai được dùng dữ liệu nào

| Quyết định | Dữ liệu dùng để chọn | Cố ý không dùng |
|---|---|---|
| D1, `gbm_attacker_sim` chỉ dùng nhóm quan hệ với lịch sử (`novelty`, `freeman`, `rhythm`, `history`) | không có tìm kiếm; căn cứ là kiểm định dấu vân tay có điều kiện và ablation | ATO, `test`, `late` |
| D2a, Isolation Forest bỏ nhóm đặc trưng nào | **92 ATO quá khứ** (trước 09/2020, không warm-up) so với đăng nhập hợp lệ thành công của `val` | 38 ATO tương lai (chỉ báo cáo cuối; đã bị nhìn) |
| D2b, `gbm_attack_ip` bỏ nhóm đặc trưng nào | PR-AUC nhãn IP tấn công trên `val` (không ATO) | ATO, `test` |
| Phủ quyết theo `late` (thêm sau) | recall ở `attack_ip/late` (giai đoạn trôi) | - |
| Hiệu chỉnh hybrid, ngưỡng vận hành | đăng nhập hợp lệ của `val` (như bản trước) | mọi thứ khác |

Loại trừ lùi có kiểm định ghép cặp (`backward_select`): mỗi vòng thử bỏ *một* nhóm đặc trưng còn lại; nhận nhóm cho điểm tốt nhất chỉ khi cận dưới một phía 95% của hiệu số so với cấu hình hiện tại > 0, hiệu số tính bằng bootstrap ghép cặp trên cùng các cụm dương tính (ATO theo tài khoản, IP tấn công theo IP) lấy lại mẫu 300 lần; dừng khi không nhóm nào đạt hoặc sau 2 vòng, để hạn chế chọn theo nhiễu của 92 ca.

### 2. D1, mô hình chiếm tài khoản chỉ dùng đặc trưng quan hệ với lịch sử

`gbm_attacker_sim_cp2` dùng 28 đặc trưng của bốn nhóm `novelty`, `freeman`, `rhythm`, `history` và bỏ `cur`, `rarity`, `infra_ip`, `infra_asn`. Lý do (không rút ra từ kết quả huấn luyện): kiểm định dấu vân tay có điều kiện cho thấy hạ tầng IP và độ hiếm còn tách được đăng nhập giả khỏi đăng nhập hợp lệ dùng IP mới (AUC 0,67-0,72), mà hai nhóm đó vốn do `ip_tan_cong` và `bat_thuong` đảm nhiệm. PR-AUC trên val của chính bài kẻ tấn công mô phỏng tụt 0,468 → 0,318 vì val cũng mang dấu vân tay đó, cùng lý do khiến không chọn theo val ở bước này.

Recall ở FPR 1% (bản trước → bản chốt), giai đoạn test:

| Mô hình | IP tấn công (test) | IP tấn công (late) | ATO tương lai (38) | ATO cả 130 | Naive (mô phỏng) | VPN (mô phỏng) | Targeted (mô phỏng) |
|---|---|---|---|---|---|---|---|
| `gbm_attacker_sim` (50 đặc trưng) | 4,0% [3,4%-4,7%] | 3,3% [2,7%-3,9%] | 0,0% [0,0%-0,0%] | 0,0% [0,0%-0,0%] | 59,1% [57%-61%] | 50,9% [49%-53%] | 28,5% [26%-30%] |
| `gbm_attacker_sim_cp2` (28 đặc trưng) | 0,4% [0,2%-0,7%] | 0,7% [0,5%-1,0%] | 2,6% [0,0%-7,9%] | 3,1% [0,8%-5,5%] | 47,7% [45%-50%] | 37,7% [36%-40%] | 16,2% [15%-18%] |
| `isolation_forest` (50 đặc trưng) | 0,7% [0,5%-1,0%] | 2,2% [0,6%-5,0%] | 42,1% [26%-55%] | 43,1% [34%-51%] | 11,8% [10%-13%] | 6,0% [5%-7%] | 0,5% [0,2%-0,7%] |
| `isolation_forest_cp2` (43, bỏ `infra_ip`) | 0,8% [0,6%-1,1%] | 1,1% [0,5%-1,7%] | 57,9% [42%-74%] | 55,4% [47%-63%] | 13,2% [12%-14%] | 7,5% [6%-9%] | 0,1% [0,0%-0,2%] |
| `gbm_attack_ip` (giữ, sau phủ quyết) | 15,0% [11%-20%] | 11,1% [8%-15%] | 0,0% [0,0%-0,0%] | 0,0% [0,0%-0,0%] | 1,1% [0,7%-1,5%] | 1,1% [0,6%-1,4%] | 0,7% [0,4%-1,2%] |
| ứng viên `gbm_attack_ip_cp2` (44, bỏ `infra_asn`), bị phủ quyết | 14,6% [11%-19%] | 6,5% [5%-9%] | 0,0% [0,0%-0,0%] | 0,0% [0,0%-0,0%] | 1,0% [0,6%-1,5%] | 0,9% [0,5%-1,2%] | 0,7% [0,4%-1,1%] |

Recall trên kẻ tấn công mô phỏng tụt đúng như ablation dự báo cho cấu hình này (47,7 / 37,7 / 16,2%). Trên ATO thật mô hình vẫn gần như không bắt được (1 trên 38 ca).

### 3. D2a, Isolation Forest chọn nhóm đặc trưng trên 92 ATO quá khứ

Isolation Forest (bản nhẹ 100 cây), 92 ATO quá khứ so với đăng nhập hợp lệ thành công của val, 92 ca dương, 155.579 âm; chỉ số chọn: `recall@fpr=0.01`; nhận nhóm khi cận dưới một phía 95% của hiệu số ghép cặp > 0

Vòng 1: cấu hình hiện tại 8 nhóm (50 đặc trưng), `recall@fpr=0.01` 0,3587, ROC-AUC 0,9249, PR-AUC 0,0024, recall@1% 35,9%

| Bỏ nhóm | Số đặc trưng còn | `recall@fpr=0.01` | Hiệu số | Cận dưới | ROC-AUC | PR-AUC | Recall@1% | Nhận |
|---|---|---|---|---|---|---|---|---|
| `infra_ip` | 43 | 0,5109 | +0,1522 | +0,0967 | 0,9428 | 0,0057 | 51,1% | **có** |
| `cur` | 48 | 0,3587 | +0,0000 | -0,0544 | 0,9037 | 0,0031 | 35,9% | |
| `freeman` | 42 | 0,3587 | +0,0000 | -0,0646 | 0,9340 | 0,0025 | 35,9% | |
| `history` | 47 | 0,3261 | -0,0326 | -0,0978 | 0,9254 | 0,0028 | 32,6% | |
| `rhythm` | 42 | 0,2935 | -0,0652 | -0,1196 | 0,9323 | 0,0019 | 29,3% | |
| `rarity` | 43 | 0,1522 | -0,2065 | -0,2717 | 0,8256 | 0,0008 | 15,2% | |
| `infra_asn` | 44 | 0,1087 | -0,2500 | -0,3263 | 0,7898 | 0,0008 | 10,9% | |
| `novelty` | 41 | 0,0978 | -0,2609 | -0,3335 | 0,9233 | 0,0010 | 9,8% | |

Vòng 2: cấu hình hiện tại 7 nhóm (43 đặc trưng), `recall@fpr=0.01` 0,5109, ROC-AUC 0,9428, PR-AUC 0,0057, recall@1% 51,1%

| Bỏ nhóm | Số đặc trưng còn | `recall@fpr=0.01` | Hiệu số | Cận dưới | ROC-AUC | PR-AUC | Recall@1% | Nhận |
|---|---|---|---|---|---|---|---|---|
| `freeman` | 35 | 0,5217 | +0,0109 | -0,0330 | 0,9515 | 0,0065 | 52,2% | |
| `rhythm` | 35 | 0,4565 | -0,0543 | -0,0979 | 0,9493 | 0,0036 | 45,7% | |
| `cur` | 41 | 0,4457 | -0,0652 | -0,1003 | 0,9407 | 0,0049 | 44,6% | |
| `history` | 40 | 0,4022 | -0,1087 | -0,1739 | 0,9505 | 0,0034 | 40,2% | |
| `novelty` | 34 | 0,3587 | -0,1522 | -0,2198 | 0,9616 | 0,0032 | 35,9% | |
| `rarity` | 36 | 0,3370 | -0,1739 | -0,2418 | 0,9204 | 0,0027 | 33,7% | |
| `infra_asn` | 37 | 0,3370 | -0,1739 | -0,2422 | 0,8990 | 0,0023 | 33,7% | |

Kết quả: giữ `cur`, `novelty`, `history`, `rhythm`, `freeman`, `rarity`, `infra_asn`; bỏ `infra_ip`

Kết quả: bỏ nhóm `infra_ip`. Hai nhóm quan trọng nhất cho Isolation Forest là `novelty` và `infra_asn` (bỏ đi recall tụt còn 9,8% và 10,9%), khớp ablation ([`ml-rba-evaluation.md#kieu-tan-cong-moi`](ml-rba-evaluation.md#kieu-tan-cong-moi) mục 4.3) nhưng ở đây trên tập chọn độc lập với 38 ca tương lai.

Xác nhận trên 38 ATO tương lai (bản đầy đủ 300 cây; đã bị nhìn): recall ở FPR 1% của Isolation Forest 42,1% [26-55] → 57,9% [42-74], ROC-AUC 0,953 → 0,963; trên cả 130 ATO 43,1% → 55,4%. Mức cải thiện trên tập chọn (+15,2 điểm) và trên 38 ca (+15,8 điểm) gần bằng nhau, nhưng không nên đọc con số 57,9% như ước lượng độc lập cho triển khai. Cái giá: Isolation Forest mất khả năng bắt IP tấn công hàng loạt (ROC-AUC `attack_ip/test` 0,685 → 0,534), vai trò đó thuộc `ip_tan_cong`.

### 4. D2b, `gbm_attack_ip` chọn nhóm đặc trưng trên val, rồi phủ quyết theo `late`

gbm_attack_ip, PR-AUC nhãn IP tấn công trên val: 1.996 ca dương, 197.118 âm; chỉ số chọn: `pr_auc`; nhận nhóm khi cận dưới một phía 95% của hiệu số ghép cặp > 0

Vòng 1: cấu hình hiện tại 8 nhóm (50 đặc trưng), `pr_auc` 0,5466, ROC-AUC 0,9254, PR-AUC 0,5466, recall@1% 19,6%

| Bỏ nhóm | Số đặc trưng còn | `pr_auc` | Hiệu số | Cận dưới | ROC-AUC | PR-AUC | Recall@1% | Nhận |
|---|---|---|---|---|---|---|---|---|
| `infra_asn` | 44 | 0,5534 | +0,0068 | +0,0020 | 0,9234 | 0,5534 | 21,0% | **có** |
| `novelty` | 41 | 0,5460 | -0,0006 | -0,0034 | 0,9246 | 0,5460 | 20,3% | |
| `infra_ip` | 43 | 0,5451 | -0,0015 | -0,0169 | 0,9263 | 0,5451 | 20,0% | |
| `history` | 47 | 0,5450 | -0,0015 | -0,0039 | 0,9250 | 0,5450 | 19,3% | |
| `cur` | 48 | 0,5448 | -0,0018 | -0,0035 | 0,9251 | 0,5448 | 19,1% | |
| `rhythm` | 42 | 0,5434 | -0,0031 | -0,0073 | 0,9240 | 0,5434 | 19,2% | |
| `freeman` | 42 | 0,5433 | -0,0033 | -0,0071 | 0,9234 | 0,5433 | 19,7% | |
| `rarity` | 43 | 0,4827 | -0,0639 | -0,0761 | 0,9084 | 0,4827 | 15,3% | |

Vòng 2: cấu hình hiện tại 7 nhóm (44 đặc trưng), `pr_auc` 0,5534, ROC-AUC 0,9234, PR-AUC 0,5534, recall@1% 21,0%

| Bỏ nhóm | Số đặc trưng còn | `pr_auc` | Hiệu số | Cận dưới | ROC-AUC | PR-AUC | Recall@1% | Nhận |
|---|---|---|---|---|---|---|---|---|
| `infra_ip` | 37 | 0,5483 | -0,0051 | -0,0218 | 0,9252 | 0,5483 | 21,6% | |
| `freeman` | 36 | 0,5435 | -0,0099 | -0,0142 | 0,9230 | 0,5435 | 19,7% | |
| `novelty` | 35 | 0,5432 | -0,0102 | -0,0144 | 0,9212 | 0,5432 | 19,9% | |
| `history` | 41 | 0,5426 | -0,0108 | -0,0159 | 0,9229 | 0,5426 | 20,1% | |
| `rhythm` | 36 | 0,5426 | -0,0108 | -0,0151 | 0,9206 | 0,5426 | 19,3% | |
| `cur` | 42 | 0,5414 | -0,0120 | -0,0168 | 0,9193 | 0,5414 | 19,2% | |
| `rarity` | 37 | 0,4028 | -0,1506 | -0,1687 | 0,8850 | 0,4028 | 12,4% | |

Kết quả: giữ `cur`, `novelty`, `history`, `rhythm`, `freeman`, `rarity`, `infra_ip`; bỏ `infra_asn`

Cuộc chọn (chỉ dùng val) đề xuất bỏ `infra_asn`: PR-AUC 0,5466 → 0,5534, cận dưới hiệu số +0,0020. Sau đó kiểm tra giai đoạn trôi phân phối (không dùng để chọn):

| | `attack_ip/test` recall@FPR 1% | `attack_ip/late` recall@FPR 1% |
|---|---|---|
| `gbm_attack_ip` (50 đặc trưng) | 15,0% [11-20] | **11,1%**[8-15] |
| ứng viên bỏ `infra_asn` (44 đặc trưng) | 14,6% [11-19] | **6,5%**[5-9] |

Cận trên một phía 95% của hiệu số (mới − cũ) ở `late` là −0,032 < 0 nên phủ quyết: giữ bản trước. Cải thiện +0,007 PR-AUC trên một tháng val không đáng đổi lấy suy giảm gần một nửa khi phân phối trôi. Ba điểm cần lưu ý khi đánh giá quyết định này: (1) mục đích của `gbm_attack_ip` là chạy được nhiều tháng sau khi huấn luyện; (2) quy tắc phủ quyết được thêm sau khi đã thấy kết quả, không phải quy tắc đăng ký trước; (3) ứng viên đã lưu (`gbm_attack_ip_cp2`), muốn dùng thì dựng lại hybrid với nó (`train_final` có sẵn logic, chỉ cần tắt `late_guard`).

### 5. Kết quả trước → sau

Recall ở FPR 1% trên chính âm tính của mỗi bài (khoảng tin cậy 95% theo cụm dương tính, bootstrap 300 lần), giai đoạn test:

| Mô hình | IP tấn công (test) | IP tấn công (late) | ATO tương lai (38) | ATO cả 130 | Naive (mô phỏng) | VPN (mô phỏng) | Targeted (mô phỏng) |
|---|---|---|---|---|---|---|---|
| `hybrid` | 12,3% [9%-16%] | 7,3% [5%-10%] | 26,3% [13%-39%] | 23,8% [16%-32%] | 47,1% [45%-49%] | 37,2% [35%-39%] | 17,8% [16%-20%] |
| **`hybrid_cp2` (chốt)** | 12,4% [9%-17%] | 7,2% [5%-10%] | 36,8% [21%-51%] | 31,5% [24%-40%] | 36,4% [34%-38%] | 27,0% [25%-29%] | 8,4% [7%-10%] |

- ATO thật: cải thiện đến từ Isolation Forest bỏ `infra_ip`; ROC-AUC `ato/future` 0,923 → 0,934.
- IP tấn công: không đổi (cùng `gbm_attack_ip`).
- Kẻ tấn công mô phỏng: giảm cả ba kiểu; Targeted giảm nhiều nhất (17,8% → 8,4%) vì phần lớn tín hiệu Targeted trước đây đến từ hạ tầng IP.
- Nguồn báo động (ngưỡng chọn trên val, FPR 1%, `ato/future`): Isolation Forest 28,9%, `chiem_tai_khoan` 2,6%, `ip_tan_cong` 0%.

### 6. Ngưỡng vận hành của bản chốt

Ngưỡng chọn chỉ trên đăng nhập hợp lệ thành công của val, chuyển nguyên sang test và late (`python -m ml.rba.explain_eval operating`):

| FPR mục tiêu (val) | Ngưỡng | FPR thực tế val / test / late | Cảnh báo nhầm / 10 nghìn đăng nhập | Recall ATO thật tương lai (38) | Recall IP tấn công (test) | Recall mô phỏng naive | Recall mô phỏng vpn | Recall mô phỏng targeted |
|---|---|---|---|---|---|---|---|---|
| 1,0% | 2,391 | 1,00% / 0,93% / 0,95% | 93 | 31,6% | 12,1% | 37,0% | 27,4% | 8,7% |
| 0,1% | 3,345 | 0,10% / 0,11% / 0,12% | 11 | 7,9% | 3,9% | 18,8% | 12,1% | 1,8% |

Độ chính xác của cảnh báo (phần cảnh báo là tấn công thật) theo tỉ lệ tấn công giả định trong số đăng nhập thành công, dùng recall ATO thật tương lai:

| Tỉ lệ tấn công | FPR 1,0% | FPR 0,1% |
|---|---|---|
| 1 trên 10.000 | 0,34% | 0,74% |
| 1 trên 1.000 | 3,28% | 6,93% |
| 1 trên 100 | 25,50% | 42,92% |

- Ngưỡng chuyển sang test/late tốt như bản trước: FPR thực tế 0,93% / 0,95% (test / late) cho mục tiêu 1% và 0,11% / 0,12% cho 0,1%.
- Số cảnh báo nhầm/10 nghìn đăng nhập: 93 (trước 102) và 11 (trước 10).
- Độ chính xác của cảnh báo ở mức 0,1%: 0,74% nếu tấn công 1 trên 10.000 (trước 0,25%); ở mức 1%: 0,34% (trước 0,26%). Vẫn rất thấp khi tấn công hiếm: đây là giới hạn của mọi hệ thống chấm điểm rủi ro, không riêng mô hình này.
- Giải thích cảnh báo của hybrid chốt cho kết quả cùng dạng (xoá yếu tố nêu ra làm mất 100% cảnh báo, ngẫu nhiên 71-95%; ba yếu tố vẫn chỉ là phần chủ đạo với thành phần không giám sát): [`ml-rba-evaluation.md#giai-thich`](ml-rba-evaluation.md#giai-thich) mục 9.

### 7. Giới hạn

1. 38 ATO tương lai đã bị nhìn: số trên chúng xác nhận hướng cải thiện chứ không phải ước lượng "sạch"; chọn nhóm đặc trưng chỉ dùng 92 ca quá khứ.
2. ATO của RBA có đặc điểm nhân tạo (nhà mạng/quốc gia cực hiếm): Isolation Forest bỏ `infra_ip` mạnh lên vì `rarity` và `infra_asn`, nhóm phát hiện độ hiếm, được để lại; khả năng đó có thể không còn khi kẻ tấn công dùng nhà mạng phổ biến (Targeted, VPN cùng nước).
3. Recall trên kẻ tấn công mô phỏng vẫn là cận trên cho kẻ tấn công thật: D1 loại phần lớn đường tắt IP nhưng bộ mô phỏng chưa được sửa (D1b, để lại cho bước sau: sinh lại với IP mượn từ đăng nhập của người cũng đang dùng IP mới).
4. Phủ quyết theo `late` thêm sau khi thấy kết quả (mục 4).
5. Một tháng val để chọn `gbm_attack_ip`; không có cách nào biết cải thiện nhỏ trên val có bền hay không nếu không có thêm tháng, chính vì vậy cần phủ quyết.
6. Số vòng tìm kiếm nhỏ (2 vòng × 8 nhóm) để hạn chế chọn theo nhiễu; không thử tổ hợp nhiều nhóm cùng lúc.

### 8. Tái lập

```bash
cd backend
venv\Scripts\python.exe -m ml.rba.selection search          # hai cuộc chọn (Isolation Forest trên ATO quá khứ, gbm_attack_ip trên val) -> ml/artifacts/rba_cp2/selection.json
venv\Scripts\python.exe -m ml.rba.selection train           # huấn luyện mô hình cuối, phủ quyết theo late, dựng hybrid_cp2
venv\Scripts\python.exe -m ml.rba.report gbm_attack_ip_cp2 gbm_attacker_sim_cp2 isolation_forest_cp2 hybrid_cp2 --n-boot 300
venv\Scripts\python.exe -m ml.rba.analysis hybrid_cp2
venv\Scripts\python.exe -m ml.rba.explain_eval all          # mặc định chạy trên hybrid_cp2 (thêm --hybrid hybrid để chạy bản trước)
venv\Scripts\python.exe -m pytest tests/test_rba_selection.py
```

<a id="so-sanh"></a>

## Phần 7. So với công cụ thương mại và baseline học thuật
Hai câu hỏi khác nhau, trả lời riêng: (1) hệ thống này thiếu gì so với sản phẩm thương mại trưởng thành (Okta,
Microsoft Entra ID Protection, Auth0), đọc từ tài liệu công khai, không có quyền truy cập nội bộ, không đo được
hiệu năng thật của họ; (2) hệ thống đo lường được gì so với baseline học thuật (Freeman et al. 2016), số đo
được trực tiếp trên cùng dữ liệu, cùng khung đánh giá.

### 1. So với công cụ thương mại (từ tài liệu công khai)

Giới hạn của việc so sánh này trước khi đọc bảng: nguồn là tài liệu/blog công khai của nhà cung cấp (liệt kê ở
cuối mục), không phải benchmark độc lập. Không đo được recall/FPR thật của họ (họ không công bố số trên bộ dữ liệu
chung). So sánh chỉ ở mức có/không có khả năng đó và cơ chế được công bố, không phải "ai chính xác hơn". Trong bảng, "một phần" là có nhưng hạn chế hoặc không rõ cơ chế, "-" nghĩa là không
thấy trong tài liệu công khai; bảng ghi theo trạng thái hệ thống tại thời điểm so sánh (khi đó rule engine có 19 luật).

| Khả năng | Hệ thống này | Okta (Adaptive MFA + ThreatInsight) | Microsoft Entra ID Protection | Auth0 (Attack Protection) |
|---|---|---|---|---|
| Luật tần suất/nhịp (brute force, credential stuffing, password spray) | 19 luật, [`rule-catalog.md`](rule-catalog.md) | ThreatInsight (mạng lưới nhiều khách hàng) | (password spray là 1 loại risk detection) | Brute-force Protection, Suspicious IP Throttling |
| Chấm điểm rủi ro ML | `hybrid_cp2`: 2 mô hình có giám sát (LightGBM) + 1 không giám sát (Isolation Forest), tự huấn luyện, minh bạch kiến trúc | "data-driven risk engine", không công bố kiến trúc | ML tính điểm tin cậy 3 mức (thấp/vừa/cao), không công bố kiến trúc | tài liệu công khai không nói rõ ML hay luật cho Attack Protection |
| Mật khẩu rò rỉ (breached password) | chưa có | - (không thấy trong tài liệu Adaptive MFA) | Leaked Credentials (đối chiếu kho rò rỉ) | Breached Password Detection (theo kiểu HaveIBeenPwned) |
| Chặn bot/CAPTCHA | một phần: `bot_user_agent`/`scripted_client` (chỉ dựa UA/chữ ký client, không CAPTCHA) | - | - | Bot Detection → thách thức CAPTCHA |
| Di chuyển bất khả thi | tầng 1 + rule engine + `impossible_travel_geo` (ML) | một phần: "anomalous location" (không rõ có dùng khoảng cách/vận tốc) | "Atypical travel" | Adaptive MFA: Impossible Travel |
| Giải thích từng cảnh báo | tối đa 3 yếu tố/cảnh báo, SHAP/z-score, câu tiếng Việt "thường…→nay…" ([`ml-rba-evaluation.md#giai-thich`](ml-rba-evaluation.md#giai-thich)) | System Log `DebugContext`/`DebugData` (lý do dạng nhãn, vd "Anomalous device") | báo cáo Risky sign-ins có chi tiết loại phát hiện, có gắn nhãn "AI confirmed sign-in safe" khi tự sửa | không thấy giải thích per-alert công khai |
| Ngưỡng thích nghi theo user/nhóm | nới lỏng theo phản hồi "báo nhầm", không bao giờ tự siết dưới mức nhóm ([`feedback-loop.md`](feedback-loop.md)) | hồ sơ hành vi cập nhật dần theo mỗi lần đăng nhập thành công; tài khoản mới mặc định risk cao | một phần: không thấy tài liệu công khai nói rõ mức cá nhân hoá | một phần: không thấy tài liệu công khai nói rõ |
| Thời gian phát hiện | tất cả real-time (đồng bộ trong `/login`, p95 xem [`performance.md`](performance.md)) | real-time (ThreatInsight/Risk Engine đồng bộ) | có cả hai: real-time (5-10 phút mới lên báo cáo) và offline (tới 48 giờ), một số phát hiện của Entra ID chủ ý trễ để chính xác hơn | real-time |
| Phản ứng tự động | step-up OTP (mô phỏng), khoá tài khoản/IP có hạn, admin mở khoá | chặn/MFA theo policy cấu hình | Conditional Access: MFA, chặn tới khi SSPR, tự làm sạch nếu remediate | chặn theo luật, thách thức CAPTCHA |
| Tương quan nhiều tài khoản/chiến dịch | gom theo hạ tầng chung (IP/ASN/UA) | (mạng ThreatInsight liên-khách hàng, quy mô lớn hơn nhiều) | (Microsoft Threat Intelligence toàn cầu) | một phần: không thấy tài liệu công khai chi tiết |
| Tín hiệu danh tiếng liên-khách hàng (nhiều tổ chức) | không có, chỉ thấy log của chính hệ thống này | ThreatInsight tổng hợp từ nhiều khách hàng Okta | Microsoft Threat Intelligence (quy mô hãng) | (mạng lưới Auth0/Okta) |
| Dữ liệu huấn luyện/kiểm chứng | RBA **tổng hợp** (1 bộ dữ liệu học thuật, xem giới hạn ở [`rba-data-card.md`](rba-data-card.md)) + simulator tự viết + log hệ thống tự dựng | log thật, quy mô nhiều triệu khách hàng doanh nghiệp | log thật, quy mô Microsoft 365/Azure AD toàn cầu | log thật, quy mô khách hàng Auth0/Okta CIC |
| Vận hành/hỗ trợ | dự án capstone, 2 người, 8 tuần | sản phẩm thương mại, SOC/SLA | sản phẩm thương mại, SOC/SLA, tuân thủ (SOC2, ISO...) | sản phẩm thương mại, SOC/SLA |

Hệ thống có hầu hết các loại khả năng cùng tên với ba sản phẩm trên (luật tần suất, điểm rủi ro bằng học máy, di chuyển bất khả thi,
giải thích cảnh báo, phản ứng tự động, tương quan chiến dịch). Khoảng cách thật nằm ở ba điểm mà bảng không thể hiện hết:

1. Tín hiệu danh tiếng liên-khách hàng là khác biệt lớn nhất, không thể thu hẹp bằng kỹ thuật. ThreatInsight/Microsoft Threat Intelligence tổng hợp từ hàng triệu tổ chức; hệ thống này chỉ thấy log của chính nó. Đây là lý do `distributed_bruteforce` từng có trọng số 0,0 khi hiệu chỉnh trên RBA ([`calibration.md#trong-so-luat`](calibration.md#trong-so-luat)), thiếu chính loại dữ liệu mà lợi thế thương mại lớn nhất nằm ở đó.
2. Không công cụ thương mại nào công bố recall/FPR trên dữ liệu công khai để so trực tiếp, mỗi ô ghi nhận một khả năng ở bảng trên chỉ cho biết có tính năng đó, không cho biết tính năng đó tốt bằng hay hơn. Việc này không đối xứng: hệ thống này công bố số cụ thể có khoảng tin cậy ở [`ml-rba-evaluation.md#ket-qua`](ml-rba-evaluation.md#ket-qua); ba công cụ kia thì không, nên không thể xác nhận hay bác bỏ tuyên bố tiếp thị của họ.
3. Chưa qua kiểm chứng ngoài đời trên bất kỳ quy mô nào gần với thương mại, mọi số của dự án này đến từ dữ liệu tổng hợp hoặc tự mô phỏng ([`rba-data-card.md`](rba-data-card.md), [`attack-scenarios-v2.md`](attack-scenarios-v2.md)).

Nguồn (truy cập 28/09/2026):
- Okta: [Risk scoring](https://help.okta.com/oie/en-us/content/topics/security/security_risk_scoring.htm), [Risk-Based Authentication](https://www.okta.com/identity-101/risk-based-authentication/), [ThreatInsight](https://www.okta.com/blog/2018/12/how-oktas-threatinsight-enhances-adaptive-mfa/)
- Microsoft Entra ID Protection: [Risk detection types and levels](https://learn.microsoft.com/en-us/entra/id-protection/concept-risk-detection-types), [Risk-based access policies](https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-policies)
- Auth0: [Attack Protection](https://auth0.com/docs/secure/attack-protection), [Auth0 Launches Adaptive MFA](https://auth0.com/blog/auth0-launches-adaptive-mfa/)

### 2. So với baseline học thuật (Freeman et al. 2016)

Số liệu được đo trực tiếp trên cùng bộ RBA, cùng bài kiểm tra, cùng khoảng tin cậy ở
[`ml-rba-evaluation.md#ket-qua`](ml-rba-evaluation.md#ket-qua) (mô hình `freeman_all`/`freeman_no_ip`: cài lại đúng công thức log-tỉ-số
khả năng 7 thuộc tính của Freeman, Dell'Amico, Oorschot, NDSS 2016, mà RBA được thiết kế để tái lập). Đây là so
sánh công bằng nhất trong tài liệu này vì cùng dữ liệu và cùng thước đo.

Recall @ FPR 1%, giai đoạn test, trọng số dân số:

| Họ tấn công | Freeman et al. 2016 (`freeman_all`) | `hybrid_cp2` (hệ thống này) |
|---|---|---|
| ATO thật, tương lai (38 ca) | 15,8% [7-29] | 36,8% [21-51] |
| IP tấn công (test) | 0,3% | 12,4% |
| Kẻ tấn công Naive (mô phỏng) | 35,0% | 36,4% (tương đương, Freeman hơi thấp hơn) |
| Kẻ tấn công VPN (mô phỏng) | 26,5% | 27,0% (tương đương) |
| Kẻ tấn công Targeted (mô phỏng) | 1,5% | 8,4% |

- Hơn rõ rệt ở ATO thật và IP tấn công, đúng như kỳ vọng: Freeman chỉ dùng log-tỉ-số của 7 thuộc tính đơn lẻ,
  không có tín hiệu hạ tầng (ASN/IP tần suất) hay nhịp độ mà `hybrid_cp2` có qua `gbm_attack_ip`/Isolation Forest.
- Xấp xỉ nhau ở kẻ tấn công mô phỏng Naive/VPN: hai phương pháp học/tính cùng loại tín hiệu (mới lạ so với hồ sơ
  user) nên hội tụ; khác biệt trong khoảng nhiễu.
- Mô hình học máy không thắng ở mọi bài: ở lần đánh giá đầu (trước khi sửa bộ mô phỏng, [`ml-rba-evaluation.md#ket-qua`](ml-rba-evaluation.md#ket-qua) mục "Đính chính"), Freeman từng vượt Isolation Forest ở Naive (ROC-AUC 0,93 so với 0,76), baseline đơn giản vẫn cạnh tranh được ở một số bài, không nên coi là lỗi thời.
- Baseline không hiệu chỉnh lại cho `hybrid_cp2` (không có nhóm đặc trưng để bỏ/giữ), so sánh này dùng nguyên bản Freeman cho cả hai cột, chỉ cột "hệ thống này" đổi.

Kết luận so với học thuật: hệ thống hơn baseline NDSS 2016 rõ rệt ở đúng hai chỗ có giá trị vận hành nhất (ATO
thật, IP tấn công hàng loạt) nhờ thêm tín hiệu hạ tầng/nhịp độ mà Freeman không có trong công thức gốc; ở kẻ tấn công
mô phỏng né tránh tốt (Targeted) cả hai đều yếu (8,4% và 1,5%), xác nhận đây là giới hạn của cách tiếp cận
(chấm điểm theo thuộc tính đăng nhập), không phải của một mô hình cụ thể.
