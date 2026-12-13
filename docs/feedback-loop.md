# Vòng phản hồi và ngưỡng thích nghi

> Báo cáo thực nghiệm theo giai đoạn: thiết kế và số đo được ghi tại thời điểm thực hiện, hệ thống đã thay đổi sau đó. Mô tả hệ thống
> hiện hành: [`architecture.md`](architecture.md).

Mô phỏng 8 vòng liên tiếp trên pipeline của hệ thống (rule engine, bộ chấm điểm kết hợp, mô hình `hybrid_cp2`). Mã:
[`backend/scripts/feedback_loop_sim.py`](../backend/scripts/feedback_loop_sim.py). Cơ chế ngưỡng thích nghi và tính lại định kỳ:
[`app/detection/adaptive_threshold.py`](../backend/app/detection/adaptive_threshold.py), [`scripts/retrain_from_feedback.py`](../backend/scripts/retrain_from_feedback.py).

## Kết quả chính

- Tài khoản hay bị báo nhầm (dùng lại đúng kịch bản báo nhầm đã gặp ở [`alert-intelligence-v2.md`](alert-intelligence-v2.md): IP Việt Nam
  thật, ASN và quốc gia rất hiếm so với RBA khiến riêng mô hình học máy vượt ngưỡng) bị báo ở các vòng 1, 2, 3.
- Từ vòng 4 trở đi tài khoản này không còn bị báo nhầm, và không bị báo lại ở vòng nào trong 8 vòng.
- Tài khoản bị tấn công thật (IP trong danh sách chặn) vẫn bị phát hiện ở cả 8/8 vòng: ngưỡng thích nghi không làm mất phát hiện thật.

## Từng vòng

| Vòng | Tài khoản hay báo nhầm có bị báo | threshold_delta sau khi tính lại | Số phản hồi tích luỹ | Tài khoản bị tấn công |
|---|---|---|---|---|
| 1 | Có | 0.0 | 1 | Bị phát hiện (lock) |
| 2 | Có | 0.0 | 2 | Bị phát hiện (lock) |
| 3 | Có | 12.0 | 3 | Bị phát hiện (lock) |
| 4 | Không | 12.0 | 3 | Bị phát hiện (lock) |
| 5 | Không | 12.0 | 3 | Bị phát hiện (lock) |
| 6 | Không | 12.0 | 3 | Bị phát hiện (lock) |
| 7 | Không | 12.0 | 3 | Bị phát hiện (lock) |
| 8 | Không | 12.0 | 3 | Bị phát hiện (lock) |

## Diễn giải

- `MIN_FEEDBACK_FOR_PERSONAL_THRESHOLD` = 3 (`app/detection/adaptive_threshold.py`), nên hai vòng đầu chưa có điều chỉnh dù đã có phản
  hồi. Đây là chủ ý thiết kế: mẫu quá nhỏ thì không đáng tin.
- `threshold_delta` chỉ nới lỏng (không bao giờ âm) và được tính lại từ đầu mỗi lần chạy trên toàn bộ lịch sử phản hồi tích luỹ, không cộng
  dồn theo số lần chạy script (docstring `retrain_from_feedback.py`).
- Kịch bản tấn công dùng `blocklist_hit` (luật ép hành động, không phụ thuộc `ActionBands`), nên về thiết kế không thể bị ảnh hưởng bởi
  ngưỡng thích nghi của một tài khoản khác. Bảng trên đo trực tiếp để xác nhận điều này.

## Hai biến nhiễu và cách kiểm soát

Cả hai biến nhiễu được đo trực tiếp khi xây dựng script. Nếu không kiểm soát, cả hai đều tự làm giảm điểm rủi ro theo thời gian, khiến báo
nhầm "ngừng" vì lý do khác chứ không phải nhờ `threshold_delta`, và kết luận của mô phỏng sẽ sai.

1. Quen dần theo số lượt đăng nhập: điểm rủi ro giảm mạnh (32 → 22/100) chỉ sau một lượt đăng nhập thành công bổ sung, vì đặc trưng RBA
   nhạy với độ dày lịch sử của tài khoản, không chỉ với độ quen của IP/ASN lần đó. Kiểm soát: đưa lịch sử đăng nhập về đúng mức nền sau mỗi
   vòng, giữ nguyên `UserRiskProfile`.
2. Trôi theo thời gian lịch: kể cả khi đã đưa lịch sử về mức nền, điểm vẫn trôi nhẹ (32 → 30 → 30 → 29) nếu các vòng cách nhau nhiều ngày,
   vì đặc trưng tuổi tài khoản tăng theo thời gian của kịch bản dù số dòng lịch sử không đổi. Kiểm soát: các vòng cách nhau vài giây.

## Giới hạn

- Chỉ có một tài khoản hay báo nhầm và một kịch bản tấn công, chạy 1 lần: đủ để kiểm chứng cơ chế (ngưỡng giảm báo nhầm theo phản hồi mà
  không làm mất phát hiện thật), không đủ để ước lượng mức giảm báo nhầm trung bình.
- Việc biết chắc đâu là báo nhầm đến từ kịch bản tự dựng, không phải phán đoán của quản trị viên thật; sai sót của con người ở bước phản
  hồi không được mô phỏng.
- `threshold_delta` áp dụng đều cho cả ba mốc (`alert_at`, `step_up_at`, `lock_at`); chưa thử chỉnh riêng từng mốc (ví dụ chỉ nới
  `alert_at`, giữ `lock_at`), dù cách đó có thể an toàn hơn cho các mốc nghiêm trọng.
- Script tính lại ngưỡng chưa được lên lịch chạy tự động; hiện chạy thủ công hoặc gọi trực tiếp trong mô phỏng.
- Các vòng cách nhau vài giây để cô lập đúng hiệu ứng cần đo, không phản ánh nhịp đăng nhập thật của một người.
