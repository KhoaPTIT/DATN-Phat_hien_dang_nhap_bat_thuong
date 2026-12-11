# Mục lục tài liệu

Tài liệu gồm hai loại: **hiện hành** (mô tả hệ thống đang chạy) và **ghi chép theo thời điểm** (thiết kế và số đo tại lúc thực
hiện từng phần, có dòng ghi chú ở đầu tệp). Khi hai loại khác nhau, tài liệu hiện hành là chuẩn.

## Bắt đầu

| Tài liệu | Nội dung |
|---|---|
| [`../README.md`](../README.md) | Giới thiệu, cài đặt, khởi động |
| [`architecture.md`](architecture.md) | Kiến trúc: thành phần, luồng một lần đăng nhập, hai mô hình, cách gộp điểm, số đo, giới hạn |
| [`getting-started.md`](getting-started.md) | Môi trường phát triển, dữ liệu mẫu, lỗi thường gặp |
| [`demo-guide.md`](demo-guide.md) | Demo một lệnh, kịch bản demo, xử lý sự cố |
| [`otp-email.md`](otp-email.md) | Gửi mã OTP qua Gmail SMTP |
| [`geoip-setup.md`](geoip-setup.md) | Cài GeoLite2 |
| [`reproduction-guide.md`](reproduction-guide.md) | Tái lập các số đo theo thứ tự phụ thuộc |

## Tham chiếu

| Tài liệu | Nội dung |
|---|---|
| [`api-contract.md`](api-contract.md) | Endpoint, định dạng request/response, xác thực |
| [`db-schema.md`](db-schema.md) | Các bảng PostgreSQL |
| [`rule-catalog.md`](rule-catalog.md) | 24 luật, sinh tự động từ mã (test báo lỗi nếu lệch) |
| [`rba-features.md`](rba-features.md) | Đặc tả 50 đặc trưng của `hybrid_cp2` |
| [`model-card-rba.md`](model-card-rba.md) | Thẻ mô hình `hybrid_cp2` |
| [`rba-data-card.md`](rba-data-card.md) | Bộ dữ liệu RBA (dữ liệu tổng hợp) và cách trích dẫn |
| [`calibration-corpus.md`](calibration-corpus.md) | Bộ kịch bản có nhãn (39 họ) dùng để hiệu chỉnh và đo |
| [`security-review.md`](security-review.md) | Rà soát bảo mật, bảo vệ cổng quản trị, dữ liệu cá nhân |

## Đánh giá

| Tài liệu | Nội dung |
|---|---|
| [`behavior-coverage-matrix.md`](behavior-coverage-matrix.md) | Hành vi nào bị bắt, bởi tín hiệu nào, báo nhầm bao nhiêu |
| [`lanl-validation.md`](lanl-validation.md) | Kiểm chứng phương pháp trên log xác thực thật LANL |
| [`acceptance-mr34.md`](acceptance-mr34.md) | Nghiệm thu: hồi quy, độ phủ, E2E, hiệu năng, soak |
| [`soak-test.md`](soak-test.md) | Soak test 60 phút |
| [`performance.md`](performance.md) | Đo và tối ưu tốc độ `POST /login` |

## Ghi chép theo thời điểm

| Chủ đề | Tài liệu |
|---|---|
| Khung hệ thống, mô hình địa lý-thời gian | [`e2e-test-report.md`](e2e-test-report.md), [`ml-evaluation.md`](ml-evaluation.md) |
| Học máy trên RBA | [`rba-evaluation.md`](rba-evaluation.md), [`rba-baseline-comparison.md`](rba-baseline-comparison.md), [`ml-evaluation-v2.md`](ml-evaluation-v2.md), [`ml-holdout-ablation.md`](ml-holdout-ablation.md), [`ml-explanations.md`](ml-explanations.md), [`ml-model-selection.md`](ml-model-selection.md) |
| Rule engine, tích hợp, dashboard | [`rule-replay.md`](rule-replay.md), [`rule-tuning.md`](rule-tuning.md), [`rule-ml-overlap.md`](rule-ml-overlap.md), [`hybrid-risk-engine.md`](hybrid-risk-engine.md), [`realtime-integration.md`](realtime-integration.md), [`alert-intelligence-v2.md`](alert-intelligence-v2.md), [`campaign-correlation.md`](campaign-correlation.md), [`feedback-loop.md`](feedback-loop.md), [`automated-response.md`](automated-response.md), [`dashboard-v2.md`](dashboard-v2.md), [`attack-scenarios-v2.md`](attack-scenarios-v2.md), [`model-b-geo-time.md`](model-b-geo-time.md), [`e2e-test-report-v2.md`](e2e-test-report-v2.md), [`commercial-comparison.md`](commercial-comparison.md), [`untested-behaviors-measured.md`](untested-behaviors-measured.md) |
| Hợp nhất kiến trúc | [`rule-unification.md`](rule-unification.md), [`geo-model-integration.md`](geo-model-integration.md), [`incident-unification.md`](incident-unification.md) |
| Hiệu chỉnh, mở rộng hành vi | [`rule-recalibration.md`](rule-recalibration.md), [`vn-recalibration.md`](vn-recalibration.md), [`behavior-expansion-1.md`](behavior-expansion-1.md), [`behavior-expansion-2.md`](behavior-expansion-2.md), [`combined-rules.md`](combined-rules.md) |
