# Đo bổ sung 7 hành vi chưa có số đo

> Báo cáo thực nghiệm theo giai đoạn: thiết kế và số đo được ghi tại thời điểm thực hiện, hệ thống đã thay đổi sau đó. Mô tả hệ thống
> hiện hành: [`architecture.md`](architecture.md).

Hai thay đổi về sau cần lưu ý khi đọc số liệu:

- Kết quả được đo khi hệ thống còn tầng 1 (luật đếm riêng) và tầng 2 (điểm cộng trọng số). Hai tầng này sau đó đã gộp vào rule engine; so
  sánh trước/sau trên đúng các kịch bản này ở [`architecture-history.md#mot-bo-luat`](architecture-history.md#mot-bo-luat) mục 3.
- Tầng 3 không còn tạo cảnh báo `ml_anomaly` riêng mà trở thành nguồn `ml_geo`; bộ chạy kịch bản dùng chung đã sửa cách dựng lịch sử nền
  và được đo lại ở [`ml-geo-model.md#nguon-ml-geo`](ml-geo-model.md#nguon-ml-geo) mục 5-6.

Báo cáo kiểm chứng trực tiếp (không chỉ đọc mã) 7 hành vi còn được đánh dấu "chưa đo" trong ma trận hành vi lúc đó
([`behavior-coverage-matrix.md`](behavior-coverage-matrix.md)), dùng lại hạ tầng kịch bản có sẵn (`ml/attack_scenarios.py`,
`scripts/attack_scenario_runner.py`). Mã: `backend/scripts/measure_untested_behaviors.py`.

Mỗi hành vi được đo hai điều: (1) luật có khớp không (gọi thẳng rule engine với `record=False`, trả lời câu hỏi logic của luật có đúng không,
bất kể chế độ enforce hay shadow) và (2) có tạo cảnh báo nhìn thấy được không (qua pipeline).

| Hành vi | Luật | Luật có khớp | Trọng số trong bộ chấm điểm | Có cảnh báo | Cơ chế tạo cảnh báo (nếu có) |
|---|---|---|---|---|---|
| User-Agent là bot | `bot_user_agent` | Có | 5.0% (mặc định, chưa hiệu chỉnh) | Không | - |
| Nhịp thử đều như máy | `regular_rhythm` | Có | 5.0% (mặc định, chưa hiệu chỉnh) | Có | brute_force |
| Đăng nhập từ Tor exit node | `tor_exit` | Có | 5.0% (mặc định, chưa hiệu chỉnh) | Không | - |
| Đăng nhập từ dải IP datacenter | `datacenter_ip` | Có | 5.0% (mặc định, chưa hiệu chỉnh) | Không | - |
| Đăng nhập từ dải IP VPN thương mại | `vpn_ip` | Có | 5.0% (mặc định, chưa hiệu chỉnh) | Không | - |
| Đăng nhập cùng lúc từ nhiều quốc gia | `multi_context_simultaneous` | Có | 0.0% (hiệu chỉnh, mẫu=96) | Có | hybrid_risk (rule=impossible_travel); impossible_travel; ml_anomaly |
| Tài khoản bị thử từ nhiều quốc gia | `country_hop` | Có | 0.0% (hiệu chỉnh, mẫu=58) | Không | - |

## Tóm tắt

Cả 7 luật đều khớp đúng với kịch bản dàn dựng, tức logic của từng luật không có lỗi. Tuy vậy chỉ 2/7 kịch bản có cảnh báo, và cả hai cảnh
báo đó đều do một luật khác cùng khớp (`brute_force`, `impossible_travel`) chứ không phải do luật đang đo:

- `bot_user_agent`, `regular_rhythm`, `tor_exit`, `datacenter_ip`, `vpn_ip`: chưa có dữ liệu val để hiệu chỉnh nên dùng trọng số mặc định
  5%; một mình chỉ cho điểm khoảng 5/100, xa ngưỡng `alert_at=32` (cùng tình trạng với `username_enumeration`).
- `multi_context_simultaneous` (mẫu val 96 dòng) và `country_hop` (mẫu val 58 dòng): trọng số hiệu chỉnh 0,0%, một mình không bao giờ vượt
  ngưỡng `alert_at=32` dù khớp hoàn toàn (cùng tình trạng với `distributed_bruteforce`).

Trọng số của các luật này sau đó đã được đo lại trên bộ kịch bản có nhãn ([`calibration.md#trong-so-luat`](calibration.md#trong-so-luat)).

Phát hiện thêm khi đọc mã: chú thích ở `app/detection/hybrid/combine.py` khi đó ghi "chế độ shadow chỉ quyết định RuleEngine có tự tạo cảnh
báo hay không", nhưng `app/detection/engine/engine.py::evaluate()` không tự tạo cảnh báo mà chỉ trả `Evaluation.hits`; cảnh báo duy nhất
được tạo trong `pipeline.py` dựa trên điểm gộp, áp dụng như nhau cho luật enforce lẫn shadow. Ở thời điểm đo, trên luồng `/login`, chế độ
enforce/shadow vì vậy không quyết định việc có cảnh báo hay không; chỉ trọng số mới quyết định. Về sau chế độ đã có tác động trực tiếp:
chỉ luật ở chế độ enforce mới được ép hành động tối thiểu ([`architecture.md`](architecture.md) mục 4).

## Giới hạn

- Mỗi kịch bản chạy đúng 1 lần, tham số vượt hẳn ngưỡng, không đo độ nhạy ở biên.
- Kết quả "luật có khớp" xác nhận logic đúng trên một kịch bản cụ thể, không phải tỉ lệ phát hiện trên nhiều biến thể.
- IP công khai là IP thật (Tor/datacenter/VPN lấy từ `backend/threat_intel/`), không phải hạ tầng tấn công thật.
