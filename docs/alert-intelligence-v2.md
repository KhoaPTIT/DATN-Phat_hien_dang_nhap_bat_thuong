# Cảnh báo thông minh v2

> **Ghi chép theo thời điểm**: mô tả và số đo lúc đó, giữ để truy vết; hệ thống đã thay đổi ở các MR sau (đến). Bản hiện hành: [`architecture.md`](architecture.md) · mục lục tài liệu: [`README.md`](README.md).

> **** Đổi chống trùng lặp thành mô hình **sự cố**: gộp theo tài khoản (hoặc IP nếu tên đăng nhập không tồn tại), không còn
> theo họ tấn công, cửa sổ 15 phút **trượt** theo lần gần nhất; họ tấn công lấy theo luật đã ép hành động (nếu có) của lần thử
> quyết định: xem [`incident-unification.md`](incident-unification.md). Số đo dưới đây là ảnh chụp.
>
> ****: `Benign_control` **không còn bị báo**. Hai lỗi của chính kịch bản đã sửa (lịch sử thiếu GeoIP/ASN/thiết bị quen/giờ
> quen; "thói quen" là 10 lần trong 10 giờ rồi im 10 ngày) và `hybrid_cp2` có độ lệch miền cho người dùng Việt Nam: cùng kịch bản
> đã sửa, mô hình cho 0,29 khi chưa có độ lệch, 0,006 khi có, xem [`vn-recalibration.md`](vn-recalibration.md) mục 4.

Kịch bản có nhãn tự đặt (không phải RBA: RBA không có nhãn "họ tấn công") chạy trên chính pipeline thật (rule engine v2 + hybrid risk engine, model `hybrid_cp2` thật), DB SQLite cô lập mỗi kịch bản, mã nguồn: [`backend/scripts/alert_intelligence_sim.py`](../backend/scripts/alert_intelligence_sim.py). Cơ chế (novelty, gán họ tấn công, ưu tiên, chống trùng lặp): [`app/detection/alert_intelligence.py`](../backend/app/detection/alert_intelligence.py).

## Kết quả chính

- **Giảm số cảnh báo nhờ chống trùng lặp**: 7 lần pipeline đề xuất khác "allow" → còn lại 3 hàng `Alert` sau khi gộp, giảm **57.1%** (gần như toàn bộ đến từ `reputation_burst`, xem diễn giải).
- **Tỉ lệ kịch bản có nhãn thực sự vượt ngưỡng "alert" một mình**: 40.0% (2/5), câu hỏi khác với độ chính xác gán họ, xem diễn giải.
- **Độ chính xác gán họ tấn công gợi ý, trong số kịch bản thực sự có alert**: **100.0%** (2 kịch bản có alert trong số 5 kịch bản có nhãn).
- **Báo nhầm phát hiện được**: 1, benign_control (xem diễn giải, liên quan trực tiếp phát hiện PSI drift).

## Từng kịch bản

| Kịch bản | Họ kỳ vọng | Số lần đề xuất khác allow | Số alert còn lại | Họ được gán | Đúng? |
|---|---|---|---|---|---|
| `brute_force`, 8 lần sai liên tiếp vào 1 tài khoản (ngưỡng 5 lần/300s) | Đoán và dò mật khẩu | 0 | 0 | *(không có alert nào)* | |
| `bot_user_agent`, 1 lần thử với User-Agent Googlebot | Tự động hoá | 0 | 0 | *(không có alert nào)* | |
| `impossible_travel`, Đăng nhập thành công ở Hà Nội rồi Mỹ chỉ sau 5 phút | Ngữ cảnh tài khoản | 1 | 1 | Ngữ cảnh tài khoản | |
| `dormant_account_login`, 1 lần thành công 100 ngày trước (VN) rồi đăng nhập lại từ Trung Quốc | Ngữ cảnh tài khoản | 0 | 0 | *(không có alert nào)* | |
| `reputation_burst`, 5 lần đăng nhập thành công liên tiếp từ 1 IP trong blocklist | Danh tiếng hạ tầng | 5 | 1 | Danh tiếng hạ tầng | |
| `benign_control`, Đăng nhập bình thường khớp lịch sử quen thuộc (đối chứng âm) | *(không có, đối chứng âm)* | 1 | 1 | đăng nhập bất thường | |

## Diễn giải

- `reputation_burst` là kịch bản đo giảm ALERT rõ nhất: `blocklist_hit` ghi đè (điểm 100/lock) một cách tất định ở mọi lần, nên "số lần đề xuất khác allow" phản ánh đúng số lần nếu không chống trùng lặp mỗi lần sẽ ra 1 alert riêng, gán họ đúng ("Danh tiếng hạ tầng") ở cả 5 lần trước khi gộp, không chỉ lần đầu.
- `brute_force`, `bot_user_agent`, `dormant_account_login`: luật liên quan có khớp (`evaluation.hits`) nhưng không tự vượt ngưỡng "alert" của hybrid risk engine một mình, đúng như hiệu chỉnh đã đo (một luật ồn đứng một mình đóng góp trọng số thấp, cần thêm bằng chứng khác mới đủ), không phải lỗi. Không tính vào mẫu đo độ chính xác gán họ (không có alert nào để gán), tách riêng thành `detection_rate_pct` để không đánh đồng "gán sai họ" với "không đủ tự tin để báo", hai vấn đề khác nhau.
- `impossible_travel`: hai IP thật đều cũng khớp `datacenter_ip` (8.8.8.8 nằm trong danh sách datacenter thật đã tải, xác nhận trực tiếp qua `ThreatIntel.in_datacenter`), nhưng `impossible_travel` (severity cao hơn, trọng số hiệu chỉnh lớn hơn) vẫn thắng đúng như kỳ vọng. `dormant_account_login` Lúc đầu dùng chung IP này và bị gán nhầm thành "Danh tiếng hạ tầng" (datacenter_ip thắng, trọng số cao hơn dormant_account_login), không phải lỗi code, mà là chọn IP kịch bản chưa cẩn thận (vô tình kéo theo một bằng chứng luật khác mạnh hơn); đã đổi sang IP sạch (CHINA_IP, xác nhận không nằm trong danh sách datacenter/VPN nào) trước khi chạy bản cuối này.
- **`benign_control` (đối chứng âm) tạo ra 1 báo nhầm**: mô hình ML (`hybrid_cp2`) một mình vượt ngưỡng "alert" cho một lần đăng nhập hoàn toàn khớp lịch sử quen thuộc của chính tài khoản đó, không luật nào khớp. Nguyên nhân xác định được trực tiếp (không phải suy đoán): quốc gia/ASN Việt Nam của IP dùng trong kịch bản cực hiếm so với phân bố huấn luyện của RBA nên đặc trưng `rare_country`/`rare_asn`/`llr_*` bị đẩy rất cao, chính xác là hệ quả của phát hiện PSI drift đã công bố (`docs/realtime-integration.md`), lần này đo được cụ thể bằng một ca báo nhầm thật thay vì chỉ số PSI trừu tượng. Không sửa bằng cách né tránh (đổi sang IP không phải Việt Nam) vì hệ thống demo nên được thử với đúng loại lưu lượng thật của nó, giữ nguyên và báo cáo trung thực. Hệ quả thực tế: `attack_family` gợi ý cho alert do một mình ML dẫn đầu (không có luật nào đồng hành) nên được đọc kèm cảnh giác cao hơn bình thường trên hệ thống demo hiện tại, sẽ bớt xảy ra khi hybrid_cp2 được hiệu chỉnh lại cho đúng quy mô dữ liệu thật (việc chưa làm, đã ghi).

## Giới hạn

- Nhãn "họ tấn công" của từng kịch bản do người viết kịch bản (tôi) tự đặt khi thiết kế kịch bản để có thể đo được, không phải kịch bản tấn công đối kháng độc lập, thư viện tấn công mô phỏng đầy đủ, đối kháng hơn là.
- Chưa có kịch bản "ML dẫn đầu đúng ý ĐỊNH" (chỉ hybrid_cp2 tự phát hiện, không kèm luật, và không phải báo nhầm do drift), `benign_control` vô tình cho thấy đúng trường hợp ML dẫn đầu nhưng đó là báo nhầm, không phải ví dụ tốt.
- Cửa sổ chống trùng lặp (15 phút, `alert_intelligence.DEDUP_WINDOW`) là hằng số tự chọn, chưa đối chiếu với khoảng cách thời gian thật giữa các đợt tấn công (out of scope).
- Chỉ 6 kịch bản, chạy 1 lần (không lặp lại với seed ngẫu nhiên khác), đủ để kiểm chứng cơ chế hoạt động đúng và phát hiện được vấn đề thật (báo nhầm do drift), không đủ để ước lượng độ chính xác gán họ trên diện rộng như một bộ đánh giá thống kê nghiêm túc.
