# Phản ứng tự động: mô phỏng toàn bộ luồng

> Báo cáo thực nghiệm theo giai đoạn: thiết kế và số đo được ghi tại thời điểm thực hiện, hệ thống đã thay đổi sau đó. Mô tả hệ thống
> hiện hành: [`architecture.md`](architecture.md).

Thay đổi về sau cần lưu ý: lần thử bị từ chối vì đang khoá và lần nhập sai mã OTP hiện được đếm cho hai luật `blocked_retry` (yêu cầu
xác thực thêm khi hết khoá) và `otp_guessing` (khoá khi sai từ 10 mã trong 24 giờ), xem [`calibration.md#mo-rong-2`](calibration.md#mo-rong-2).
Mã OTP hiện được gửi qua email thay vì trả trong response ([`otp-email.md`](otp-email.md)). Chính sách khoá theo kết quả mật khẩu cũng đã
thay đổi ([`architecture.md`](architecture.md) mục 4).

Mô phỏng chạy qua HTTP (`TestClient`, đi qua router thay vì gọi thẳng pipeline). Mã: [`backend/scripts/automated_response_sim.py`](../backend/scripts/automated_response_sim.py).
Cơ chế: [`app/detection/response_execution.py`](../backend/app/detection/response_execution.py), [`app/routers/auth.py`](../backend/app/routers/auth.py),
[`app/routers/blocklist.py`](../backend/app/routers/blocklist.py).

## Kịch bản 1: Khoá tự động (lock)

Nạn nhân có tài khoản thật; kẻ tấn công có mật khẩu đúng (bị lộ từ nơi khác) nhưng đăng nhập từ một ASN đã bị chặn.

| Bước | Kết quả |
|---|---|
| 1. Nạn nhân đăng nhập bình thường (trước khi bị tấn công) | Thành công |
| 2. Kẻ tấn công đăng nhập đúng mật khẩu từ ASN đã bị chặn | HTTP 423, `locked=True`; đạt |
| 3. Mục khoá mới nhắm vào tài khoản (không phải IP kẻ tấn công) | Đạt |
| 4. Nạn nhân đăng nhập lại (IP riêng của họ, mật khẩu đúng) | Bị khoá theo (423); đạt |
| 5. Quản trị viên thấy mục khoá trong `GET /blocklist` | Đạt |
| 6. Quản trị viên mở khoá (`DELETE /blocklist/{id}`) | HTTP 204; đạt |
| 7. Nạn nhân đăng nhập lại sau khi được mở khoá | Thành công |

## Kịch bản 2: Xác thực thêm (step_up, OTP giả lập)

Không có luật nào ép `step_up` theo cách `blocklist_hit` ép `lock`, nên hành động `step_up` được ép trực tiếp qua `hybrid_runtime` (kỹ
thuật `_spy_on_evaluate` đã dùng trong `tests/test_pipeline_mr15.py`), xem docstring của script.

| Bước | Kết quả |
|---|---|
| 1. Đăng nhập đúng mật khẩu, hành động bị ép là `step_up` | HTTP 200, `step_up_required=True`; đạt |
| 2. Tạo thử thách OTP (challenge_id và mã demo) | Đạt |
| 3. Xác thực với mã sai | Bị từ chối, thông báo "Mã xác thực không đúng hoặc đã hết hạn."; đạt |
| 4. Xác thực với mã đúng | HTTP 200, thành công; đạt |

## Diễn giải

- Bước 4 của kịch bản 1: khi tài khoản có thật, khoá tự động khoá chính tài khoản (`lock_kind_and_value` trong
  `app/detection/response_execution.py`). Sau một lần bị dò trúng mật khẩu từ hạ tầng khả nghi, chủ tài khoản cũng không đăng nhập được
  từ bất kỳ IP nào cho tới khi quản trị viên mở khoá hoặc hết `LOCK_TTL` (30 phút). Đây là lựa chọn ưu tiên an toàn: nếu mật khẩu đã lộ,
  cần chặn mọi lần đăng nhập cho tới khi xác minh qua kênh khác; đổi lại, người dùng hợp lệ phải chịu chi phí thật.
- Bước kiểm tra trước (`app/routers/auth.py`) không tra ASN vì tốn chi phí, nên bước 2 chỉ bị chặn sau khi mật khẩu đã được xác thực và
  pipeline chấm điểm xong. Bước 4 bị chặn ngay ở bước kiểm tra trước vì lần này mục khoá theo tên tài khoản, loại có được kiểm tra. Cả hai
  đường đều đúng, chỉ khác điểm chặn.
- `step_up` không có điều kiện tất định nào để tái tạo tự nhiên qua toàn bộ rule engine và mô hình (phụ thuộc vào hiệu chỉnh
  `ActionBands`, xem [`hybrid-risk-engine.md`](hybrid-risk-engine.md)), nên ép hành động qua `hybrid_runtime` là cách kiểm thử phù hợp.

## Giới hạn

- Cả hai kịch bản chạy 1 lần để minh hoạ cơ chế, không phải khảo sát thống kê.
- Mô phỏng dùng SQLite trong bộ nhớ và fakeredis (không phải PostgreSQL/Redis thật); số đo độ trễ ở mục dưới được đo riêng qua HTTP.
- Kịch bản `step_up` dùng hành động ép cứng, không cho biết ngưỡng `step_up` dễ hay khó đạt trên dữ liệu thật; đó là câu hỏi của việc
  hiệu chỉnh `ActionBands` ([`hybrid-risk-engine.md`](hybrid-risk-engine.md)).
- Chưa mô phỏng OTP hết hạn, quá số lần thử sai hay thử thách bị dùng lại; các nhánh này đã có test đơn vị trong
  `backend/tests/test_auth_mr16.py`.

## Độ trễ (đo riêng qua HTTP, PostgreSQL thật, `scripts/benchmark_login.py`)

30 request tuần tự cho mỗi kịch bản, cùng máy, cùng phiên đo. Số tuyệt đối cao hơn lần đo cơ sở trước đó vì máy đang chạy nhiều tiến
trình khác lúc đo, không phải do thay đổi đang đánh giá; cột chênh lệch tách hai hiệu ứng này.

| Kịch bản | min | median | p95 | max |
|---|---|---|---|---|
| Sai mật khẩu (pipeline chạy nền, không đổi) | 347,8 ms | 596,0 ms | 1.193,4 ms | 2.366,9 ms |
| Đúng mật khẩu (chờ kết quả chấm điểm) | 641,8 ms | 735,6 ms | 793,9 ms | 2.730,1 ms |
| Chênh lệch (median) | | +139,6 ms | | |

Chênh lệch trung vị (khoảng 140 ms) cùng bậc với chi phí pipeline trong tiến trình đã đo ([`architecture-history.md#tich-hop`](architecture-history.md#tich-hop)
mục 3.1: trung bình 28,1 ms, p99 134,2 ms). Phần lớn khác biệt tuyệt đối giữa hai lần đo (735 ms so với 280 ms ở lần đo trước) đến từ môi
trường đo; số so sánh đáng tin là hai đường được đo trong cùng một phiên như bảng trên.
