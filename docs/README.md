# Tài liệu

Thư mục này chứa tài liệu kỹ thuật của hệ thống phát hiện đăng nhập bất thường. Hệ thống chấm điểm rủi ro 0-100 cho mỗi lần đăng nhập vào
một web app mẫu bằng bộ luật phát hiện kết hợp hai mô hình học máy, rồi quyết định cho qua, cảnh báo, yêu cầu xác thực thêm bằng OTP qua
email hoặc khoá tạm. Giới thiệu chung, cài đặt và khởi động: [`README.md`](../README.md) ở thư mục gốc.

Tài liệu chia làm hai loại. Tài liệu chính mô tả hệ thống ở phiên bản hiện hành. Báo cáo thực nghiệm theo giai đoạn ghi lại thiết kế và số
đo tại thời điểm thực hiện từng bước, có dòng ghi chú ở đầu tệp; khi hai loại khác nhau, tài liệu chính là chuẩn.

## Tài liệu chính

| Tài liệu | Nội dung |
|---|---|
| [`architecture.md`](architecture.md) | Kiến trúc: thành phần, đường đi của một lần đăng nhập, sự cố và cảnh báo, hai mô hình học máy, cách gộp điểm và hành động, số đo chính, giới hạn |
| [`behavior-coverage-matrix.md`](behavior-coverage-matrix.md) | Ma trận 31 hành vi đăng nhập bất thường: tín hiệu phát hiện, tỉ lệ bắt, báo nhầm, phân loại |
| [`testing.md`](testing.md) | Kiểm thử và nghiệm thu: kiểm thử tự động, đầu-cuối trên trình duyệt, hồi quy, hiệu năng, soak test, lỗi phát hiện |
| [`api-contract.md`](api-contract.md) | 21 endpoint, định dạng request/response, xác thực |
| [`db-schema.md`](db-schema.md) | 15 bảng PostgreSQL và migration |
| [`rule-catalog.md`](rule-catalog.md) | 24 luật phát hiện, tham số, ánh xạ MITRE ATT&CK (sinh tự động từ mã) |
| [`model-card-rba.md`](model-card-rba.md) | Thẻ mô hình `hybrid_cp2`: dữ liệu, cách huấn luyện, kết quả, ngưỡng, giới hạn |
| [`security-review.md`](security-review.md) | Rà soát bảo mật, bảo vệ cổng quản trị, proxy công khai, dữ liệu cá nhân |

## Cài đặt và vận hành

| Tài liệu | Nội dung |
|---|---|
| [`getting-started.md`](getting-started.md) | Chạy hệ thống trong môi trường phát triển, dữ liệu mẫu, kịch bản tấn công, lỗi thường gặp |
| [`demo-guide.md`](demo-guide.md) | Demo một lệnh trên cơ sở dữ liệu riêng, kịch bản demo, xử lý sự cố |
| [`otp-email.md`](otp-email.md) | Gửi mã OTP qua Gmail SMTP và các bảo đảm an toàn |
| [`geoip-setup.md`](geoip-setup.md) | Cài đặt GeoLite2-City và GeoLite2-ASN |
| [`reproduction-guide.md`](reproduction-guide.md) | Tái lập các số đo theo thứ tự phụ thuộc |

## Dữ liệu, mô hình và đánh giá

| Tài liệu | Nội dung |
|---|---|
| [`rba-data-card.md`](rba-data-card.md) | Bộ dữ liệu RBA (dữ liệu tổng hợp, CC BY 4.0), cách trích dẫn, quy tắc sử dụng |
| [`rba-features.md`](rba-features.md) | Đặc tả 50 đặc trưng của `hybrid_cp2` |
| [`ml-rba-evaluation.md`](ml-rba-evaluation.md) | Đánh giá học máy trên RBA: khung đánh giá, kết quả 13 mô hình, bảng đầy đủ, kiểu tấn công mới và ablation, giải thích cảnh báo, chốt `hybrid_cp2`, so sánh với công cụ thương mại |
| [`ml-geo-model.md`](ml-geo-model.md) | Mô hình địa lý-thời gian: so sánh Isolation Forest/LOF/Autoencoder với tầng 2, kiểu bất thường bổ sung, nguồn bằng chứng `ml_geo` |
| [`calibration.md`](calibration.md) | Bộ kịch bản có nhãn 39 họ, hiệu chỉnh trọng số luật, độ lệch miền cho người dùng Việt Nam, mở rộng hành vi, luật kết hợp |
| [`lanl-validation.md`](lanl-validation.md) | Kiểm chứng phương pháp trên log xác thực thật của LANL |

## Báo cáo thực nghiệm sinh bởi script

| Chủ đề | Tài liệu |
|---|---|
| Rule engine và bộ chấm điểm kết hợp trên RBA | [`rule-replay.md`](rule-replay.md), [`rule-tuning.md`](rule-tuning.md), [`rule-ml-overlap.md`](rule-ml-overlap.md), [`hybrid-risk-engine.md`](hybrid-risk-engine.md), [`campaign-correlation.md`](campaign-correlation.md) |
| Mô phỏng qua pipeline | [`attack-scenarios-v2.md`](attack-scenarios-v2.md), [`untested-behaviors-measured.md`](untested-behaviors-measured.md), [`alert-intelligence-v2.md`](alert-intelligence-v2.md), [`feedback-loop.md`](feedback-loop.md), [`automated-response.md`](automated-response.md) |
| Hiệu năng | [`performance.md`](performance.md) (viết tay), [`soak-test.md`](soak-test.md) |
| Lịch sử kiến trúc | [`architecture-history.md`](architecture-history.md) (tích hợp vào luồng đăng nhập, hợp nhất một bộ luật) |

Thư mục [`figures/`](figures/) chứa biểu đồ do script sinh ra: so sánh mô hình địa lý-thời gian (`ml-*.png`, dùng trong
[`ml-geo-model.md`](ml-geo-model.md)) và phân bố giờ đăng nhập của dữ liệu mẫu (`login_hour_distribution.png`, xem
[`getting-started.md`](getting-started.md) mục 6).

## Thuật ngữ dùng trong các báo cáo

- Tầng 1, tầng 2, tầng 3: ba cơ chế phát hiện của phiên bản đầu, gồm luật đếm riêng trên Redis (dò mật khẩu, nhồi thông tin đăng nhập,
  di chuyển bất khả thi), điểm rủi ro cộng theo trọng số cố định, và mô hình địa lý-thời gian. Tầng 1 và tầng 2 sau đó được gộp vào rule
  engine ([`architecture-history.md#mot-bo-luat`](architecture-history.md#mot-bo-luat)); tầng 3 trở thành nguồn bằng chứng `ml_geo`
  ([`ml-geo-model.md#nguon-ml-geo`](ml-geo-model.md#nguon-ml-geo)).
- "Vững": hành vi được tín hiệu riêng của nó bắt ở ít nhất 50% biến thể, với báo nhầm của chính tín hiệu đó không quá 1% lần thử hợp lệ
  ([`behavior-coverage-matrix.md`](behavior-coverage-matrix.md)).
- Các thư mục kết quả như `ml/artifacts/corpus/mr27/`, `mr28/`, `mr29/` và tên test như `test_pipeline_mr21.py` là tên thật trong mã
  nguồn, giữ nguyên để tra cứu.

## Tệp được sinh tự động

Các tệp sau do script ghi ra; chạy lại script sẽ ghi đè nội dung, kể cả các chỉnh sửa thủ công:

| Tệp | Script |
|---|---|
| `rule-catalog.md` | `python -m app.detection.engine.catalog --write` (test `test_rule_engine_catalog.py` báo lỗi nếu tệp lệch với mã) |
| `rule-replay.md` | `python -m app.detection.engine.replay ... --out <tệp>` |
| `rule-tuning.md` | `python -m ml.rba.rule_tuning tune` |
| `rule-ml-overlap.md` | `python -m ml.rba.rule_overlap` |
| `hybrid-risk-engine.md` | `python -m ml.rba.hybrid_calibrate` |
| `campaign-correlation.md` | `python -m ml.rba.campaign_correlation_eval` |
| `attack-scenarios-v2.md` | `python -m scripts.attack_scenario_runner` |
| `alert-intelligence-v2.md` | `python -m scripts.alert_intelligence_sim` |
| `automated-response.md` | `python -m scripts.automated_response_sim` |
| `feedback-loop.md` | `python -m scripts.feedback_loop_sim` |
| `untested-behaviors-measured.md` | `python -m scripts.measure_untested_behaviors` |
| `soak-test.md` | `python -m scripts.soak_test` |
