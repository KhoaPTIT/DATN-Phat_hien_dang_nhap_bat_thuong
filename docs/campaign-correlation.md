# Tương quan chiến dịch

> Báo cáo thực nghiệm theo giai đoạn: thiết kế và số đo được ghi tại thời điểm thực hiện, hệ thống đã thay đổi sau đó. Mô tả hệ thống
> hiện hành: [`architecture.md`](architecture.md).

Báo cáo kiểm chứng thuật toán gom chiến dịch theo đồ thị (`app/detection/campaign_correlation.py`) trên 141 dòng ATO của bộ RBA. Đây là các
ca chiếm tài khoản có trong bộ dữ liệu, không phải kẻ tấn công mô phỏng, nhưng vẫn là dữ liệu tổng hợp theo Wiefling et al.
([`rba-data-card.md`](rba-data-card.md)). Mã sinh báo cáo: [`ml/rba/campaign_correlation_eval.py`](../backend/ml/rba/campaign_correlation_eval.py).

## Mức trần: hạ tầng có được dùng lại qua nhiều nạn nhân không

Trong 141 dòng ATO (cả 141 dòng đều biết ASN), 117 dòng (83.0%) có cùng ASN với ít nhất một dòng ATO khác, tạo thành 22 ASN được dùng lại.
Phần lớn ATO vì vậy không phải tấn công đơn lẻ và có cơ sở để gom thành chiến dịch. Con số này chưa có ràng buộc thời gian (mức trần); các
bảng dưới đây áp cửa sổ thời gian của thuật toán.

## Kết quả theo cửa sổ thời gian

| Cửa sổ | Số chiến dịch | Chiến dịch nhiều nạn nhân | Dòng ATO trong đó | % bao phủ | Chiến dịch lớn nhất |
|---|---|---|---|---|---|
| 1 ngày | 130 | 7 | 16 | 11.3% | 4 dòng / 4 TK / 0.0 ngày (ASN [3280]) |
| 7 ngày | 118 | 15 | 36 | 25.5% | 4 dòng / 4 TK / 0.0 ngày (ASN [3280]) |
| 30 ngày | 80 | 26 | 85 | 60.3% | 10 dòng / 10 TK / 76.6 ngày (ASN [197175]) |
| 90 ngày | 60 | 21 | 101 | 71.6% | 18 dòng / 17 TK / 282.1 ngày (ASN [206801]) |

## Ba chiến dịch lớn nhất ở cửa sổ 30 ngày (kiểm tra định tính)

- 10 dòng, 10 tài khoản khác nhau, trải 76.6 ngày, ASN [197175], quốc gia ['CA', 'ID', 'RO']
- 7 dòng, 7 tài khoản khác nhau, trải 89.3 ngày, ASN [206801], quốc gia ['RO']
- 6 dòng, 6 tài khoản khác nhau, trải 50.9 ngày, ASN [206801], quốc gia ['RO']

## Diễn giải

- Cửa sổ càng dài thì số chiến dịch nhiều nạn nhân và độ bao phủ càng tăng (gộp được các đợt tái xuất hiện cách xa nhau), nhưng cũng dễ
  gộp nhầm hai đợt không liên quan tình cờ dùng chung một ASN lớn. Không có cửa sổ nào đúng tuyệt đối; đây là đánh đổi phải chọn.
- Một số chiến dịch lớn nhất kéo dài nhiều tháng với khoảng chục tài khoản bị nhắm, phù hợp với hình ảnh một hạ tầng bị lạm dụng lâu dài
  (proxy hoặc hosting giá rẻ được nhiều kẻ tấn công thuê lại) hơn là một cụm ngẫu nhiên do trùng ASN.
- Cửa sổ dùng trong luồng đăng nhập (`app/detection/pipeline.py`) là 24 giờ, không phải con số cho độ bao phủ cao nhất ở bảng trên, vì hai
  câu hỏi khác nhau. Trên RBA, câu hỏi là hạ tầng có được dùng lại qua nhiều tháng không (141 dòng rải trong cả năm, cần cửa sổ dài mới
  thấy). Trong vận hành, câu hỏi là có nên gộp ngay trong ngày để cảnh báo còn kịp hành động không; cửa sổ dài ngày sẽ khiến một chiến dịch
  ở trạng thái mở hàng tháng trên dashboard.

## Giới hạn

- RBA là dữ liệu tổng hợp (Wiefling et al., CC BY 4.0); 141 ATO được mô phỏng theo phân phối thật, không phải tấn công thật ngoài đời. Số
  liệu cho thấy thuật toán hoạt động đúng ý định (khôi phục được cụm hạ tầng dùng chung), không chứng minh hiệu quả trên tấn công thật.
- Nhiều giá trị IP trong bản RBA công khai có vẻ đã được ẩn danh về dải riêng (10.x.x.x), nên báo cáo dùng ASN làm tín hiệu chính. Luồng
  đăng nhập thật có IP đầy đủ nên có thể tương quan tốt hơn số đo ở đây.
- Chưa đo định lượng tỉ lệ gộp nhầm (hai đợt độc lập bị coi là một chiến dịch chỉ vì dùng chung một ASN lớn); mới kiểm tra định tính trên
  vài chiến dịch lớn nhất.
- Việc gán chiến dịch trong luồng đăng nhập là tăng dần: cảnh báo mới chỉ mở rộng chiến dịch đang có, không gộp lại hai chiến dịch đã tách
  khi có cảnh báo bắc cầu đến sau (xem docstring `pipeline.py`).
