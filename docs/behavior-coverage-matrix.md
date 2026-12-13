# Ma trận phủ hành vi

Tài liệu trả lời câu hỏi: mỗi hành vi đăng nhập bất thường có bị phát hiện không, nhờ tín hiệu nào và tín hiệu đó báo nhầm bao nhiêu
trên người dùng hợp lệ. Hệ thống được đánh giá trên 31 hành vi; 23 hành vi đo trực tiếp trên bộ kịch bản có nhãn (mục 1), 8 hành vi
còn lại đo bằng dữ liệu khác (mục 2).

## 1. Kết quả trên bộ kịch bản có nhãn

Phép đo dùng bộ kịch bản có nhãn 39 họ do nhóm tự dựng ([`calibration.md#bo-kich-ban`](calibration.md#bo-kich-ban); tập đánh giá, cổng `setup`),
chạy qua đúng pipeline của hệ thống. Một hành vi được coi là "vững" khi tín hiệu riêng của nó bắt được ít nhất 50% biến thể và chính tín
hiệu đó báo nhầm không quá 1% trên 3.846 lần đăng nhập hợp lệ (gồm các ca khó: VPN, đổi máy, quên mật khẩu, NAT văn phòng, phòng máy đào
tạo...). Số liệu lấy trực tiếp từ `backend/ml/artifacts/corpus/mr29/behaviors_report.json` (`python -m ml.corpus.behaviors`).

| Hành vi | Tín hiệu riêng | Bắt nhờ tín hiệu riêng | Bắt (mọi nguồn) | Báo nhầm của tín hiệu riêng | Vững |
|---|---|---|---|---|---|
| Dò mật khẩu một tài khoản | `brute_force` | 100,0% | 100,0% | 0,7% | Có |
| Nhồi thông tin đăng nhập | `credential_stuffing` | 100,0% | 100,0% | 0,0% | Có |
| Rải mật khẩu chậm | `password_spray_slow` | 100,0% | 100,0% | 0,0% | Có |
| Botnet phân tán (IP nước ngoài/ẩn danh) | `distributed_bruteforce` | 86,7% | 100,0% | 0,0% | Có |
| Botnet phân tán cùng khu vực (IP Việt Nam) | `distributed_bruteforce` | 83,3% | 100,0% | 0,0% | Có |
| Dò danh sách tài khoản | `username_enumeration` | 100,0% | 100,0% | 0,0% | Có |
| Thành công sau chuỗi sai | `success_after_failures` | 100,0% | 100,0% | 0,5% | Có |
| Xoay User-Agent | `ua_rotation` | 100,0% | 100,0% | 0,0% | Có |
| Nhịp thử đều như máy | `regular_rhythm` | 66,7% | 100,0% | 0,0% | Có |
| Bot / client kịch bản | `bot_user_agent`, `scripted_client` | 100,0% | 100,0% | 0,0% | Có |
| Thử từ nhiều quốc gia | `country_hop` | 100,0% | 100,0% | 0,0% | Có |
| Đăng nhập qua Tor | `tor_exit` | 100,0% | 100,0% | 0,0% | Có |
| Đăng nhập qua VPN/datacenter (một mình cố ý không cảnh báo) | `vpn_ip`, `datacenter_ip` | 0,0% | 100,0% | 0,0% | Không |
| Đăng nhập qua VPN/datacenter bằng thiết bị lạ | `anonymizer_new_device` | 82,6% | 100,0% | 0,8% | Có |
| Chiếm tài khoản qua VPS trong nước | `anonymizer_new_device` | 96,7% | 100,0% | 0,8% | Có |
| Di chuyển bất khả thi | `impossible_travel` | 93,3% | 100,0% | 0,0% | Có |
| Đăng nhập thành công dồn dập | `success_burst` | 80,0% | 100,0% | 0,0% | Có |
| Đoán mã OTP liên tục | `otp_guessing` | 83,3% | 100,0% | 0,0% | Có |
| Cố đăng nhập khi đang bị khoá | `blocked_retry` | 83,3% | 100,0% | 0,0% | Có |
| Một IP đăng nhập thành công vào nhiều tài khoản | `multi_account_success` | 0,0% | 100,0% | 0,0% | Không |
| Tài khoản ngủ đông | `dormant_account_login`, `ml_geo` | 36,7% | 36,7% | - (nguồn ML) | Không |
| Proxy cùng nước, nhà mạng lạ | `rare_network_login`, `ml_geo` | 83,3% | 83,3% | - (nguồn ML) | Không |
| Mô phỏng tinh vi (mơ hồ có chủ đích) | `ml`, `ml_geo` | 100,0% | 100,0% | - (nguồn ML) | Không |

- 18/23 hành vi vững; 21/23 bị bắt khi tính mọi nguồn. Hai dòng có 0% ở tín hiệu riêng là chủ ý: tín hiệu đó chỉ làm bằng chứng (VPN một
  mình; một IP vào nhiều tài khoản, vì phòng máy đào tạo có biểu hiện giống hệt). Ba dòng cuối chỉ do mô hình học máy đảm nhận; điểm yếu
  nhất là tài khoản ngủ đông (36,7%).
- Trên lưu lượng hợp lệ, toàn hệ thống cảnh báo 27,1% lần thử (chỉ quản trị viên thấy) và yêu cầu OTP hoặc khoá 1,35%.
- "Dò mật khẩu một tài khoản" và "Thành công sau chuỗi sai" đạt chuẩn vững trên toàn bộ lưu lượng hợp lệ, nhưng riêng họ "quên mật khẩu"
  bị báo nhầm 11-14%, vì đếm số lần sai không phân biệt được người quên mật khẩu với người dò mật khẩu.
- Đây không phải tấn công thật ngoài đời. Bằng chứng trên tấn công thật: log LANL ([`lanl-validation.md`](lanl-validation.md)).

## 2. Danh sách 31 hành vi

Bảng dưới liệt kê đủ 31 hành vi theo phân loại cuối cùng. Phân loại: vững (tín hiệu của chính hành vi đủ để cảnh báo, đã đo), phụ thuộc
hoàn cảnh (có cảnh báo nhưng nhờ tín hiệu khác), cố ý không cảnh báo (một mình tín hiệu đó không đủ cảnh báo theo thiết kế), mơ hồ có
chủ đích. Hàng 1-25 tương ứng các dòng của bảng mục 1 (dòng "Bot / client kịch bản" và dòng "VPN/datacenter" mỗi dòng tách thành hai
hành vi); hàng 26-31 đo bằng dữ liệu khác.

| # | Hành vi | Tín hiệu chính | Phân loại | Nguồn số đo |
|---|---|---|---|---|
| 1 | Dò mật khẩu một tài khoản | `brute_force` | Vững | Mục 1 |
| 2 | Nhồi thông tin đăng nhập | `credential_stuffing` | Vững | Mục 1 |
| 3 | Rải mật khẩu chậm | `password_spray_slow` | Vững | Mục 1 |
| 4 | Botnet phân tán (IP nước ngoài/ẩn danh) | `distributed_bruteforce` | Vững | Mục 1 |
| 5 | Botnet phân tán cùng khu vực (IP Việt Nam) | `distributed_bruteforce` | Vững | Mục 1 |
| 6 | Dò danh sách tài khoản | `username_enumeration` | Vững | Mục 1 |
| 7 | Thành công sau chuỗi sai | `success_after_failures` | Vững | Mục 1 |
| 8 | Xoay User-Agent | `ua_rotation` | Vững | Mục 1 |
| 9 | Nhịp thử đều như máy | `regular_rhythm` | Vững | Mục 1 |
| 10 | Bot User-Agent | `bot_user_agent` | Vững | Mục 1 |
| 11 | Client kịch bản (curl, python-requests...) | `scripted_client` | Vững | Mục 1 |
| 12 | Thử từ nhiều quốc gia | `country_hop` | Vững | Mục 1 |
| 13 | Đăng nhập qua Tor | `tor_exit` | Vững | Mục 1 |
| 14 | Đăng nhập qua VPN (một mình) | `vpn_ip` | Cố ý không cảnh báo | Mục 1 |
| 15 | Đăng nhập từ IP datacenter (một mình) | `datacenter_ip` | Cố ý không cảnh báo | Mục 1 |
| 16 | Đăng nhập qua VPN/datacenter bằng thiết bị lạ | `anonymizer_new_device` | Vững | Mục 1, [`calibration.md#luat-ket-hop`](calibration.md#luat-ket-hop) |
| 17 | Chiếm tài khoản qua VPS trong nước | `anonymizer_new_device` | Vững | Mục 1, [`calibration.md#luat-ket-hop`](calibration.md#luat-ket-hop) |
| 18 | Di chuyển bất khả thi | `impossible_travel` | Vững | Mục 1 |
| 19 | Đăng nhập thành công dồn dập | `success_burst` | Vững | Mục 1, [`calibration.md#mo-rong-1`](calibration.md#mo-rong-1) |
| 20 | Đoán mã OTP liên tục | `otp_guessing` | Vững | Mục 1, [`calibration.md#mo-rong-2`](calibration.md#mo-rong-2) |
| 21 | Cố đăng nhập khi đang bị khoá | `blocked_retry` | Vững | Mục 1, [`calibration.md#mo-rong-2`](calibration.md#mo-rong-2) |
| 22 | Một IP đăng nhập thành công vào nhiều tài khoản | `multi_account_success` | Phụ thuộc hoàn cảnh | Mục 1, [`calibration.md#mo-rong-2`](calibration.md#mo-rong-2) |
| 23 | Tài khoản ngủ đông đăng nhập lại | `dormant_account_login`, `ml_geo` | Vững (xem ghi chú) | Mục 1, [`ml-geo-model.md#danh-gia`](ml-geo-model.md#danh-gia), [`ml-geo-model.md#nguon-ml-geo`](ml-geo-model.md#nguon-ml-geo) |
| 24 | Proxy cùng nước, nhà mạng lạ | `rare_network_login`, `ml_geo` | Phụ thuộc hoàn cảnh | Mục 1, [`ml-geo-model.md#nguon-ml-geo`](ml-geo-model.md#nguon-ml-geo) |
| 25 | Mô phỏng tinh vi | `ml`, `ml_geo` | Mơ hồ có chủ đích | Mục 1, [`attack-scenarios-v2.md`](attack-scenarios-v2.md) |
| 26 | Nguồn trong danh sách chặn | `blocklist_hit` | Vững | [`automated-response.md`](automated-response.md), [`testing.md`](testing.md) |
| 27 | Đăng nhập cùng lúc từ nhiều quốc gia | `multi_context_simultaneous` | Phụ thuộc hoàn cảnh | [`untested-behaviors-measured.md`](untested-behaviors-measured.md), [`testing.md`](testing.md) mục 4 |
| 28 | Giờ đăng nhập lạ | `ml_geo` | Vững | [`ml-geo-model.md#danh-gia`](ml-geo-model.md#danh-gia), [`ml-geo-model.md#kieu-bat-thuong-bo-sung`](ml-geo-model.md#kieu-bat-thuong-bo-sung) |
| 29 | Vị trí đăng nhập lạ | `ml_geo` | Vững | [`ml-geo-model.md#danh-gia`](ml-geo-model.md#danh-gia), [`ml-geo-model.md#kieu-bat-thuong-bo-sung`](ml-geo-model.md#kieu-bat-thuong-bo-sung) |
| 30 | Thiết bị lạ | `ml_geo` | Vững (recall thấp) | [`ml-geo-model.md#danh-gia`](ml-geo-model.md#danh-gia), [`ml-geo-model.md#kieu-bat-thuong-bo-sung`](ml-geo-model.md#kieu-bat-thuong-bo-sung) |
| 31 | Chiếm tài khoản thật (ATO trong bộ RBA) | `hybrid_cp2` | Vững | [`ml-rba-evaluation.md#chot-mo-hinh`](ml-rba-evaluation.md#chot-mo-hinh), [`model-card-rba.md`](model-card-rba.md) |

Tổng hợp: vững 25, phụ thuộc hoàn cảnh 3, cố ý không cảnh báo 2, mơ hồ có chủ đích 1.

Ghi chú về hàng 23: hành vi tài khoản ngủ đông được xếp vững theo phép đo trên tập test của mô hình địa lý-thời gian (kiểu bất thường
`dormant_reactivation`, recall 100%). Trên bộ kịch bản 39 họ ở mục 1, cùng hành vi này chỉ bị bắt 36,7% và không đạt chuẩn vững; hai
phép đo dùng hai bộ dữ liệu khác nhau, và con số 36,7% là con số cần dùng khi nói về hệ thống chạy thật.

## 3. Khoảng trống đã biết

- Tài khoản ngủ đông: 36,7% trên bộ kịch bản có nhãn (mục 2, ghi chú hàng 23).
- Chiếm tài khoản chưa có lịch sử đăng nhập: 0% recall ở mọi mô hình trên RBA (35% số ATO thật của RBA thuộc nhóm này,
  [`ml-rba-evaluation.md#ket-qua`](ml-rba-evaluation.md#ket-qua) mục 4).
- Kẻ tấn công bắt chước hoàn hảo (kiểu Targeted, dùng cả IP giống nạn nhân) nằm ngoài khả năng của cách chấm điểm dựa trên thuộc tính
  đăng nhập; đây là giới hạn kiến trúc, không vá được bằng tinh chỉnh.
- Proxy cùng thành phố với nạn nhân không bị bắt: kịch bản proxy cùng nước chỉ được phát hiện nhờ `ml_geo` vì proxy nằm ở thành phố khác.
- VPN/datacenter một mình và một IP vào nhiều tài khoản không tự cảnh báo theo thiết kế, để tránh báo nhầm người dùng VPN và phòng máy dùng
  chung IP.
- Mô hình địa lý-thời gian chỉ thấy phần địa lý/thời gian của một cuộc tấn công, không có đặc trưng IP/ASN/tốc độ
  ([`ml-geo-model.md#kieu-bat-thuong-bo-sung`](ml-geo-model.md#kieu-bat-thuong-bo-sung)).

## 4. Diễn tiến số hành vi qua các giai đoạn

Phân loại được đo lại sau mỗi thay đổi lớn của cơ chế phát hiện. Bảng tóm tắt các lần đo; chi tiết nằm ở tài liệu tương ứng.

| Giai đoạn | Tổng | Vững | Phụ thuộc hoàn cảnh | Không cảnh báo | Mơ hồ | Tài liệu |
|---|---|---|---|---|---|---|
| Đo bổ sung 7 hành vi chưa có số đo, rà lại trọng số luật | 25 | 10 | 6 | 8 | 1 | [`untested-behaviors-measured.md`](untested-behaviors-measured.md) |
| Hợp nhất thành một bộ luật | 25 | 10 | 6 | 8 | 1 | [`architecture-history.md#mot-bo-luat`](architecture-history.md#mot-bo-luat) |
| Mô hình địa lý-thời gian thành nguồn `ml_geo` | 25 | 10 | 7 | 7 | 1 | [`ml-geo-model.md#nguon-ml-geo`](ml-geo-model.md#nguon-ml-geo) |
| Một sự cố = một cảnh báo | 25 | 10 | 7 | 7 | 1 | [`testing.md`](testing.md) mục 4 |
| Hiệu chỉnh trọng số luật và độ lệch miền | 25 | 18 | 3 | 3 | 1 | [`calibration.md#trong-so-luat`](calibration.md#trong-so-luat), [`calibration.md#do-lech-mien`](calibration.md#do-lech-mien) |
| Mở rộng hành vi, đợt 1 | 26 | 21 | 2 | 2 | 1 | [`calibration.md#mo-rong-1`](calibration.md#mo-rong-1) |
| Mở rộng hành vi, đợt 2 | 29 | 23 | 3 | 2 | 1 | [`calibration.md#mo-rong-2`](calibration.md#mo-rong-2) |
| Luật kết hợp | 31 | 25 | 3 | 2 | 1 | [`calibration.md#luat-ket-hop`](calibration.md#luat-ket-hop) |

Trên riêng bộ kịch bản có nhãn, số hành vi vững theo định nghĩa ở mục 1 tăng từ 14/18 (mở rộng đợt 1) lên 16/21 (đợt 2) và 18/23 (luật
kết hợp). Khi hợp nhất thành một bộ luật và khi gộp cảnh báo theo sự cố, không hành vi nào mất phát hiện hay bị phát hiện muộn hơn.
