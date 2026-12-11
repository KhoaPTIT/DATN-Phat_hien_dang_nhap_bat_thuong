"""Huấn luyện Isolation Forest, LOF và Autoencoder cho mô hình địa lý-thời gian.

Chia train/test theo thời gian riêng cho từng tài khoản (70% đầu/30% cuối). Chi tiết: docs/ml-evaluation.md.
"""

from __future__ import annotations

import json
import os

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import KFold
from sklearn.neighbors import LocalOutlierFactor
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler

from ml.features import FEATURE_NAMES

DATA_PATH = os.path.join(os.path.dirname(__file__), "data", "features.csv")
ARTIFACTS_DIR = os.path.join(os.path.dirname(__file__), "artifacts")
TRAIN_RATIO = 0.7
RANDOM_STATE = 42
COLD_START_MIN_SUCCESSES = 5  # xem bảng `cold_start_fpr` trong meta.json
CALIBRATION_FOLDS = 5
_HISTORY_BUCKETS = ((0, 0), (1, 1), (2, 2), (3, 4), (5, 9), (10, 19), (20, 10**9))


def _fit_isolation_forest(X_scaled: np.ndarray, contamination: float) -> IsolationForest:
    return IsolationForest(n_estimators=200, contamination=contamination, random_state=RANDOM_STATE).fit(X_scaled)


def _out_of_fold_margins(train_df: pd.DataFrame, contamination: float) -> np.ndarray:
    """Biên độ (điểm bất thường − ngưỡng) của từng dòng train, chấm bởi mô hình 5-fold không học dòng đó."""
    margins = np.zeros(len(train_df))
    for fit_idx, held_idx in KFold(CALIBRATION_FOLDS, shuffle=True, random_state=RANDOM_STATE).split(train_df):
        scaler = StandardScaler().fit(train_df.iloc[fit_idx][FEATURE_NAMES].values)
        forest = _fit_isolation_forest(scaler.transform(train_df.iloc[fit_idx][FEATURE_NAMES].values), contamination)
        held = scaler.transform(train_df.iloc[held_idx][FEATURE_NAMES].values)
        margins[held_idx] = -forest.score_samples(held) + forest.offset_  # > 0 khi mô hình gắn cờ bất thường
    return margins


def fit_geo_slope(margins: np.ndarray, is_anomaly: np.ndarray) -> float:
    """Độ dốc của P(bất thường | biên độ) bằng hồi quy logistic 1 biến (Platt); mốc neo đặt lúc chấm."""
    model = LogisticRegression(C=1e6, max_iter=1000).fit(margins.reshape(-1, 1), is_anomaly.astype(int))
    return float(model.coef_[0][0])


def cold_start_fpr(forest: IsolationForest, scaler: StandardScaler, df: pd.DataFrame) -> list[dict]:
    """Tỉ lệ đăng nhập bình thường bị gắn cờ theo số lần thành công trước đó, dùng để chọn `COLD_START_MIN_SUCCESSES`."""
    flagged = forest.predict(scaler.transform(df[FEATURE_NAMES].values)) == -1
    normal = df["is_anomaly"].values == 0
    count = df["successful_login_count_so_far"].values
    rows = []
    for low, high in _HISTORY_BUCKETS:
        mask = normal & (count >= low) & (count <= high)
        if mask.any():
            rows.append({"successes_before": f"{low}" if low == high else (f"{low}+" if high >= 10**9 else f"{low}-{high}"), "normal_logins": int(mask.sum()), "flagged_share": round(float(flagged[mask].mean()), 4)})
    return rows


def time_based_split_per_user(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """70% đầu / 30% cuối theo thời gian cho từng user; không dùng train_test_split vì nó xáo trộn."""
    train_parts, test_parts = [], []
    for _, group in df.groupby("username"):
        group = group.sort_values("created_at")
        split_idx = max(1, int(len(group) * TRAIN_RATIO))
        train_parts.append(group.iloc[:split_idx])
        test_parts.append(group.iloc[split_idx:])
    return pd.concat(train_parts).reset_index(drop=True), pd.concat(test_parts).reset_index(drop=True)


def main() -> None:
    df = pd.read_csv(DATA_PATH)
    train_df, test_df = time_based_split_per_user(df)

    print(f"Train: {len(train_df)} dòng ({int(train_df['is_anomaly'].sum())} bất thường)")
    print(f"Test:  {len(test_df)} dòng ({int(test_df['is_anomaly'].sum())} bất thường)")

    X_train = train_df[FEATURE_NAMES].values
    X_test = test_df[FEATURE_NAMES].values

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    _ = scaler.transform(X_test)  # chỉ kiểm tra shape, dùng thật ở evaluate.py

    normal_mask = train_df["is_anomaly"].values == 0
    X_train_normal_scaled = X_train_scaled[normal_mask]

    contamination = max(0.01, min(0.5, float(train_df["is_anomaly"].mean())))

    models = {}

    # Isolation Forest học trên toàn bộ train
    iso_forest = _fit_isolation_forest(X_train_scaled, contamination)
    models["isolation_forest"] = iso_forest

    # độ dốc xác suất và bảng báo nhầm theo lịch sử (chấm ngoài mẫu)
    gated = train_df["successful_login_count_so_far"].values >= COLD_START_MIN_SUCCESSES
    margins = _out_of_fold_margins(train_df, contamination)
    geo_slope = fit_geo_slope(margins[gated], train_df["is_anomaly"].values[gated])
    history_fpr = cold_start_fpr(iso_forest, scaler, df)

    # LOF (novelty=True) chỉ học trên phần sạch
    lof = LocalOutlierFactor(n_neighbors=20, novelty=True, contamination=contamination)
    lof.fit(X_train_normal_scaled)
    models["local_outlier_factor"] = lof

    # Autoencoder chỉ học tái tạo dữ liệu sạch
    n_features = X_train_scaled.shape[1]
    bottleneck = max(2, n_features // 3)
    autoencoder = MLPRegressor(
        hidden_layer_sizes=(6, bottleneck, 6),
        activation="relu",
        max_iter=2000,
        random_state=RANDOM_STATE,
        early_stopping=True,
    )
    autoencoder.fit(X_train_normal_scaled, X_train_normal_scaled)
    models["autoencoder"] = autoencoder

    train_normal_recon = autoencoder.predict(X_train_normal_scaled)
    train_normal_mse = np.mean((X_train_normal_scaled - train_normal_recon) ** 2, axis=1)
    autoencoder_threshold = float(np.percentile(train_normal_mse, 100 * (1 - contamination)))

    os.makedirs(ARTIFACTS_DIR, exist_ok=True)
    joblib.dump(scaler, os.path.join(ARTIFACTS_DIR, "scaler.joblib"))
    for name, model in models.items():
        joblib.dump(model, os.path.join(ARTIFACTS_DIR, f"{name}.joblib"))

    meta = {
        "feature_names": FEATURE_NAMES,
        "contamination": contamination,
        "autoencoder_threshold": autoencoder_threshold,
        "train_rows": len(train_df),
        "test_rows": len(test_df),
        "train_anomaly_rows": int(train_df["is_anomaly"].sum()),
        "test_anomaly_rows": int(test_df["is_anomaly"].sum()),
        # Thống kê thô của train để giải thích lúc chấm: chỉ ra đặc trưng lệch nhiều nhất so với bình thường.
        "feature_mean": X_train.mean(axis=0).tolist(),
        "feature_std": X_train.std(axis=0).tolist(),
        "cold_start_min_successes": COLD_START_MIN_SUCCESSES,
        "cold_start_fpr": history_fpr,
        "geo_calibration": {
            "method": "logistic slope on out-of-fold margins, anchored at the model's own decision threshold",
            "slope": geo_slope,
            "fit_rows": int(gated.sum()),
            "fit_anomalies": int(train_df["is_anomaly"].values[gated].sum()),
        },
    }
    with open(os.path.join(ARTIFACTS_DIR, "meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)

    test_df.to_csv(os.path.join(ARTIFACTS_DIR, "test_set.csv"), index=False)

    print(f"Đã lưu 3 mô hình + scaler + meta vào {os.path.abspath(ARTIFACTS_DIR)}")
    print(f"contamination ước tính từ train set: {contamination:.3f}")
    print(f"Ngưỡng reconstruction error (autoencoder): {autoencoder_threshold:.4f}")
    print(f"MR22 — độ dốc xác suất ml_geo: {geo_slope:.2f} (học trên {int(gated.sum())} dòng train đủ {COLD_START_MIN_SUCCESSES} lần thành công)")
    print("MR22 — tỉ lệ đăng nhập BÌNH THƯỜNG bị mô hình gắn cờ, theo số lần thành công trước đó (toàn bộ dữ liệu):")
    for row in history_fpr:
        print(f"  {row['successes_before']:>6} lần: {row['flagged_share']:6.1%} của {row['normal_logins']} lần đăng nhập")


if __name__ == "__main__":
    main()
