# Cảnh báo thông minh: ưu tiên, gán họ tấn công và gộp cảnh báo

> Báo cáo thực nghiệm theo giai đoạn: thiết kế và số đo được ghi tại thời điểm thực hiện, hệ thống đã thay đổi sau đó. Mô tả hệ thống
> hiện hành: [`architecture.md`](architecture.md).

Hai thay đổi về sau cần lưu ý khi đọc số liệu:

- Cơ chế chống trùng lặp đã được thay bằng mô hình sự cố: gộp theo tài khoản (hoặc IP nếu tên đăng nhập không tồn tại), không còn theo
  họ tấn công, cửa sổ 15 phút trượt theo lần thử gần nhất; họ tấn công lấy theo luật đã ép hành động (nếu có) của lần thử quyết định
  ([`architecture.md`](architecture.md) mục 2).
- Kịch bản `benign_control` không còn bị báo. Hai lỗi của chính kịch bản đã được sửa (lịch sử thiếu GeoIP/ASN/thiết bị quen/giờ quen;
  "thói quen" là 10 lần trong 10 giờ rồi im lặng 10 ngày) và `hybrid_cp2` đã có độ lệch miền cho người dùng Việt Nam: với kịch bản đã
  sửa, mô hình cho 0,29 khi chưa trừ độ lệch và 0,006 khi đã trừ ([`calibration.md#do-lech-mien`](calibration.md#do-lech-mien) mục 4).

Các kịch bản có nhãn họ tấn công do nhóm tự đặt (RBA không có nhãn này), chạy qua pipeline của hệ thống (rule engine và bộ chấm điểm
kết hợp với mô hình `hybrid_cp2`), mỗi kịch bản dùng một cơ sở dữ liệu SQLite riêng. Mã: [`backend/scripts/alert_intelligence_sim.py`](../backend/scripts/alert_intelligence_sim.py).
Cơ chế (độ mới lạ, gán họ tấn công, độ ưu tiên, chống trùng lặp): [`app/detection/alert_intelligence.py`](../backend/app/detection/alert_intelligence.py).

## Kết quả chính

- Chống trùng lặp giảm số cảnh báo: 7 lần pipeline đề xuất khác "allow" còn lại 3 hàng `Alert` sau khi gộp, giảm 57.1% (gần như toàn bộ
  từ kịch bản `reputation_burst`).
- Tỉ lệ kịch bản có nhãn tự vượt ngưỡng "alert": 40.0% (2/5). Đây là câu hỏi khác với độ chính xác gán họ.
- Độ chính xác gán họ tấn công trong số kịch bản có cảnh báo: 100.0% (2 kịch bản có cảnh báo trong 5 kịch bản có nhãn).
- Báo nhầm: 1 (`benign_control`, liên quan trực tiếp tới độ trôi dữ liệu so với RBA).

## Từng kịch bản

| Kịch bản | Họ kỳ vọng | Số lần đề xuất khác allow | Số cảnh báo còn lại | Họ được gán | Đúng |
|---|---|---|---|---|---|
| `brute_force`: 8 lần sai liên tiếp vào 1 tài khoản (ngưỡng 5 lần/300 giây) | Đoán và dò mật khẩu | 0 | 0 | (không có cảnh báo) | Không |
| `bot_user_agent`: 1 lần thử với User-Agent Googlebot | Tự động hoá | 0 | 0 | (không có cảnh báo) | Không |
| `impossible_travel`: đăng nhập thành công ở Hà Nội rồi ở Mỹ sau 5 phút | Ngữ cảnh tài khoản | 1 | 1 | Ngữ cảnh tài khoản | Có |
| `dormant_account_login`: 1 lần thành công 100 ngày trước (Việt Nam) rồi đăng nhập lại từ Trung Quốc | Ngữ cảnh tài khoản | 0 | 0 | (không có cảnh báo) | Không |
| `reputation_burst`: 5 lần đăng nhập thành công liên tiếp từ 1 IP trong danh sách chặn | Danh tiếng hạ tầng | 5 | 1 | Danh tiếng hạ tầng | Có |
| `benign_control`: đăng nhập bình thường khớp lịch sử quen (đối chứng âm) | (đối chứng âm) | 1 | 1 | đăng nhập bất thường | Không |

## Diễn giải

- `reputation_burst` thể hiện rõ nhất việc giảm cảnh báo: `blocklist_hit` ép điểm 100/`lock` một cách tất định ở mọi lần, nên "số lần đề
  xuất khác allow" đúng bằng số cảnh báo sẽ có nếu không chống trùng lặp. Họ tấn công được gán đúng ("Danh tiếng hạ tầng") ở cả 5 lần trước
  khi gộp.
- `brute_force`, `bot_user_agent`, `dormant_account_login`: luật tương ứng có khớp nhưng một mình không vượt ngưỡng "alert", đúng như trọng
  số đã hiệu chỉnh lúc đó (một luật ồn đứng một mình đóng góp ít, cần thêm bằng chứng khác). Các kịch bản này không được tính vào độ chính
  xác gán họ (không có cảnh báo để gán) mà được tách thành `detection_rate_pct`, để không đánh đồng "gán sai họ" với "không đủ tin cậy để
  báo".
- `impossible_travel`: hai IP đều khớp thêm `datacenter_ip` (8.8.8.8 nằm trong danh sách datacenter đã tải), nhưng `impossible_travel`
  (mức nghiêm trọng và trọng số cao hơn) vẫn được chọn làm họ tấn công. Ban đầu kịch bản `dormant_account_login` dùng chung IP này và bị gán
  nhầm thành "Danh tiếng hạ tầng" vì `datacenter_ip` có trọng số cao hơn; lỗi nằm ở cách chọn IP của kịch bản, nên kịch bản đã được đổi
  sang một IP không thuộc danh sách datacenter/VPN nào trước lần chạy cuối.
- `benign_control` tạo 1 báo nhầm: riêng `hybrid_cp2` vượt ngưỡng "alert" cho một lần đăng nhập khớp hoàn toàn lịch sử quen của tài khoản,
  không luật nào khớp. Nguyên nhân đã xác định: quốc gia và ASN Việt Nam của IP trong kịch bản rất hiếm so với phân bố huấn luyện của RBA,
  nên các đặc trưng `rare_country`, `rare_asn`, `llr_*` bị đẩy rất cao. Đây là biểu hiện cụ thể của độ trôi dữ liệu đã nêu ở
  [`architecture-history.md#tich-hop`](architecture-history.md#tich-hop). Kịch bản được giữ nguyên IP Việt Nam vì đó là lưu lượng thật của hệ thống; vấn đề
  này sau đó được xử lý bằng độ lệch miền (xem phần đầu tài liệu).

## Giới hạn

- Nhãn họ tấn công của từng kịch bản do nhóm tự đặt khi thiết kế kịch bản, không phải kịch bản tấn công đối kháng độc lập.
- Chưa có kịch bản mà mô hình học máy chủ động dẫn đầu một phát hiện đúng (chỉ `hybrid_cp2` phát hiện, không kèm luật và không do độ
  trôi); `benign_control` là trường hợp mô hình dẫn đầu nhưng lại là báo nhầm.
- Cửa sổ chống trùng lặp 15 phút (`alert_intelligence.DEDUP_WINDOW`) là hằng số tự chọn, chưa đối chiếu với khoảng cách thời gian thật
  giữa các đợt tấn công.
- Chỉ có 6 kịch bản, mỗi kịch bản chạy 1 lần: đủ để kiểm chứng cơ chế và phát hiện vấn đề thật (báo nhầm do độ trôi), không đủ để ước
  lượng độ chính xác gán họ trên diện rộng.
