# Hướng dẫn tái lập kết quả

Tài liệu gom các lệnh tái lập theo đúng thứ tự phụ thuộc. Mỗi tài liệu được dẫn vẫn là nơi giải thích số liệu; tài liệu này chỉ quy định
thứ tự chạy. Nếu chỉ cần chạy hệ thống mà không huấn luyện lại mô hình hay tái lập số liệu, dừng ở giai đoạn 0 và xem
[`getting-started.md`](getting-started.md); nếu chỉ cần demo, dùng `demo\start.ps1` ([`demo-guide.md`](demo-guide.md)). Các tệp mô hình
dùng khi chạy đã có trong repo, nên giai đoạn 1-5 chỉ cần khi muốn huấn luyện lại hoặc tái lập số đo. Kiến trúc hệ thống:
[`architecture.md`](architecture.md).

Mọi lệnh chạy từ thư mục `backend/` với môi trường ảo đã kích hoạt (`venv\Scripts\activate`). Các lệnh `python -m scripts...` và
`python -m ml...` tự in tiếng Việt đúng trên console Windows, không cần đặt `PYTHONIOENCODING`.

## Giai đoạn 0: Hạ tầng và dữ liệu mẫu

Cần cho máy mới cài đặt. Chi tiết: [`getting-started.md`](getting-started.md).

```bash
docker compose up -d                                        # PostgreSQL + Redis
alembic upgrade head                                        # toàn bộ schema, 15 bảng (db-schema.md)
python -m scripts.create_admin --username admin --password "<mật khẩu quản trị>"
python -m scripts.generate_labeled_anomalies --reset        # 25 tài khoản demo (user001-025)
python -m ml.generate_dataset --reset                       # 40 tài khoản, 7 kiểu bất thường (user101-140)
```

## Giai đoạn 1: Bộ dữ liệu RBA

Bắt buộc cho giai đoạn 2-4. Cần tệp `rba-dataset.zip` (Kaggle `dasgroup/rba-dataset`, khoảng 9 GB, không giải nén) đặt ở `RBA_ZIP_PATH`,
`backend/ml/data/rba/` hoặc thư mục Downloads. Nguồn, giấy phép và lưu ý dữ liệu tổng hợp: [`rba-data-card.md`](rba-data-card.md).

```bash
python -m ml.check_env      # xác nhận tìm thấy tệp zip trước khi chạy các bước tốn thời gian
python -m ml.rba.etl        # zip -> ml/data/rba/rba_full.parquet, khoảng 5 phút
python -m ml.rba.sample     # -> rba_sample.parquet, khoảng 30 giây; 2.707.021 dòng / 401.092 user dùng cho mọi bước sau
python -m pytest tests/test_rba_features*.py tests/test_rba_model_table.py   # 29 test: đặc trưng không rò rỉ (rba-features.md)
```

## Giai đoạn 2: Bộ mô phỏng kẻ tấn công và kiểm định dấu vân tay

Cần chạy trước khi tin bất kỳ số nào của bài `attacker/*`: nếu kiểm định không đạt, bộ mô phỏng còn "dấu vân tay" và mô hình học từ nó sẽ
cho recall cao giả tạo, như đã xảy ra ở lần đánh giá đầu ([`ml-rba-evaluation.md#khung-danh-gia`](ml-rba-evaluation.md#khung-danh-gia) mục 5).

```bash
python -m ml.rba.attackers                     # bộ test, khoảng 10 phút, nên chạy nền
python -m ml.rba.attackers --period trainval   # bộ train/val để huấn luyện và chọn mô hình, khoảng 8 phút
python -m ml.rba.audit                         # kiểm định tổng thể (test): các nhóm cur/history/rhythm/rarity/infra phải xấp xỉ 0,5
python -m ml.rba.audit trainval                # tương tự cho train, val
python -m ml.rba.audit conditional             # kiểm định có điều kiện, tìm dấu vân tay còn sót ở infra_ip/rarity
```

## Giai đoạn 3: Huấn luyện và đánh giá 13 mô hình cơ sở

Dùng để so sánh các mô hình trên cùng một khung đánh giá.

```bash
python -m ml.rba.train                          # huấn luyện 13 mô hình, khoảng 8 phút -> ml/artifacts/rba/ (chỉ hybrid_cp2 có trong repo)
python -m ml.rba.report all --n-boot 300        # 13 mô hình × 11 bài, khoảng tin cậy bootstrap, khoảng 15 phút -> ml/artifacts/rba_reports/
python -m ml.rba.analysis gbm_attack_ip gbm_attacker_sim hybrid   # chuyển ngưỡng, hiệu chỉnh xác suất, phân tích đóng góp
python -m ml.rba.summary                        # bảng mô hình × bài, đọc từ báo cáo đã lưu
```

Kiểm chứng bổ sung, không bắt buộc để có số chính nhưng là căn cứ của kết luận "mô hình tổng quát kém với họ tấn công mới":

```bash
python -m ml.rba.holdout    # giấu một họ IP tấn công khỏi tập huấn luyện (ml-rba-evaluation.md#kieu-tan-cong-moi)
python -m ml.rba.ablation   # bỏ từng nhóm đặc trưng (ml-rba-evaluation.md#kieu-tan-cong-moi)
python -m ml.rba.errors     # phân tích lỗi theo trường hợp (ml-rba-evaluation.md#kieu-tan-cong-moi)
python -m ml.rba.explain_eval all --hybrid hybrid   # giải thích và ngưỡng vận hành của bản trước (ml-rba-evaluation.md#giai-thich)
```

## Giai đoạn 4: Chốt mô hình `hybrid_cp2`

Đây là mô hình `POST /login` dùng khi chạy (giai đoạn 6). Cách chọn: [`ml-rba-evaluation.md#chot-mo-hinh`](ml-rba-evaluation.md#chot-mo-hinh).

```bash
python -m ml.rba.selection all     # chọn nhóm đặc trưng (bootstrap ghép cặp) và huấn luyện, khoảng 15-20 phút -> ml/artifacts/rba/hybrid_cp2.joblib
python -m ml.rba.report gbm_attack_ip_cp2 gbm_attacker_sim_cp2 isolation_forest_cp2 hybrid_cp2 --n-boot 300
python -m ml.rba.analysis hybrid_cp2       # chuyển ngưỡng và phân tích đóng góp (ml-rba-evaluation.md#ket-qua, mục "Tóm tắt vận hành")
python -m ml.rba.explain_eval all          # giải thích và ngưỡng vận hành của bản chốt -> ml/artifacts/rba_cp2/explain/
python -m pytest tests/test_rba_selection.py   # 12 test
```

## Giai đoạn 5: Mô hình địa lý-thời gian `ml_geo`

Dùng dữ liệu tự sinh ở giai đoạn 0 (user101-140), khác bộ RBA.

```bash
python -m ml.extract_features    # trích đặc trưng, chống rò rỉ thông tin tương lai
python -m ml.train               # huấn luyện Isolation Forest/LOF/Autoencoder -> backend/ml/artifacts/
python -m ml.evaluate            # so sánh và xuất biểu đồ vào docs/figures/ (ml-geo-model.md)
```

## Giai đoạn 6: Chạy hệ thống

```bash
uvicorn app.main:app --reload --port 8000 --no-proxy-headers
```

Ở lần khởi động đầu tiên sau khi giai đoạn 4 tạo `ml/artifacts/rba/hybrid_cp2.joblib`, backend tự đăng ký mô hình vào bảng
`model_registry`, không cần lệnh nạp riêng ([`model-card-rba.md`](model-card-rba.md)). Nếu thiếu tệp mô hình, hệ thống vẫn chạy và chỉ tắt
thành phần học máy (dùng hồ sơ dự phòng chỉ có luật).

## Giai đoạn 7: Kịch bản mô phỏng qua HTTP

Mỗi script tự dựng cơ sở dữ liệu và Redis riêng trong bộ nhớ hoặc chạy qua `TestClient`, không chạy bằng `pytest` (xem docstring từng
script); kết quả được ghi thành tài liệu tương ứng trong `docs/`:

```bash
python -m scripts.attack_scenario_runner    # 9 kịch bản qua HTTP -> attack-scenarios-v2.md
python -m scripts.alert_intelligence_sim    # xếp ưu tiên và gộp cảnh báo -> alert-intelligence-v2.md
python -m scripts.feedback_loop_sim         # vòng phản hồi và ngưỡng thích nghi -> feedback-loop.md
python -m scripts.automated_response_sim    # OTP và khoá tài khoản/IP -> automated-response.md
```

Một số script (kẻ tấn công mô phỏng, thứ tự chọn IP...) không cố định hạt giống ngẫu nhiên nên số liệu có thể lệch nhẹ giữa các lần chạy;
xem lưu ý trong từng tài liệu đích trước khi so sánh với số đã công bố.

## Giai đoạn 8: Bộ kịch bản có nhãn, hiệu chỉnh và đo hành vi

Bộ 39 họ (tấn công và hợp lệ khó) chạy qua đúng pipeline, PostgreSQL và Redis giả lập trong tiến trình. Mô tả bộ dữ liệu:
[`calibration.md#bo-kich-ban`](calibration.md#bo-kich-ban). Số liệu của ma trận hành vi hiện hành lấy từ thư mục `mr29`.

```bash
python -m ml.corpus.run --split both --with-model-inputs --out-dir ml/artifacts/corpus/mr29                    # khoảng 3-5 phút
python -m ml.corpus.run --split evaluation --with-model-inputs --gate full --out-dir ml/artifacts/corpus/mr29_full
python -m ml.corpus.behaviors            # hành vi vững, báo nhầm theo họ -> mr29/behaviors_report.json (behavior-coverage-matrix.md)
python -m ml.corpus.calibrate_rules      # trọng số luật (calibration.md#trong-so-luat); --write ghi vào hồ sơ đang dùng
python -m ml.corpus.calibrate_ml         # độ lệch miền của hybrid_cp2 (calibration.md#do-lech-mien); đọc thư mục mr26
```

Tuỳ chọn `--write` ghi đè `app/detection/hybrid/profiles/rba_calibrated.json`, chỉ dùng khi chủ động hiệu chỉnh lại; bản trong repo là bản
đã dùng để đo.

## Giai đoạn 9: Kiểm chứng trên log LANL

Cần hai tệp `auth.txt.gz` (7,6 GB nén) và `redteam.txt.gz` của bộ "Comprehensive, Multi-Source Cyber-Security Events" (đăng ký trên trang
của LANL), đặt ở `ml/data/lanl/`. Chi tiết: [`lanl-validation.md`](lanl-validation.md).

```bash
python -m ml.lanl.etl         # khoảng 4 phút
python -m ml.lanl.features    # khoảng 25 phút
python -m ml.lanl.evaluate    # khoảng 5 phút -> ml/artifacts/lanl/evaluation.json
```

## Giai đoạn 10: Kiểm thử, hiệu năng, soak test

Các phép đo hiệu năng chạy trên bản sao cơ sở dữ liệu tạm, không đo trên cơ sở dữ liệu đang dùng. Kết quả: [`testing.md`](testing.md).

```bash
pytest -q                                                 # không cần Docker (SQLite trong bộ nhớ + fakeredis)
pytest -q --cov=app --cov=ml --cov=scripts                # độ phủ (pytest-cov), lâu hơn nhiều (khoảng 15 phút)
venv\Scripts\ruff.exe check .                             # nhóm lỗi F/E9 (backend/ruff.toml)
python -m scripts.benchmark_login --n 50 --accounts 10    # tuần tự, xoay vòng 10 tài khoản mới
python -m scripts.benchmark_login --n 100 --accounts 20 --concurrency 10
python -m scripts.soak_test --minutes 60 --server-pid <PID uvicorn>   # tải nhẹ liên tục, đo bộ nhớ máy chủ (soak-test.md)
```

Benchmark phải xoay vòng tài khoản: từ 8 lần đăng nhập thành công trong 10 phút vào một tài khoản sẽ khớp luật `success_burst` và bị yêu
cầu OTP hoặc khoá. Thêm `--base-url http://127.0.0.1:<cổng>` khi đo một máy chủ tạm ở cổng khác.

## Thời gian ước tính

Giai đoạn 1-4 (toàn bộ pipeline RBA từ đầu) mất khoảng 60-90 phút trên máy phát triển, phần lớn ở giai đoạn 2-4 (mô phỏng kẻ tấn công,
huấn luyện, báo cáo bootstrap). Giai đoạn 9 mất khoảng 35 phút sau khi tải dữ liệu, soak test 60 phút, các giai đoạn còn lại mỗi giai đoạn
dưới 10 phút. Không bước nào cần GPU.
