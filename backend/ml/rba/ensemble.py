"""Kết hợp mô hình, hiệu chỉnh xác suất đuôi và chọn ngưỡng theo FPR mục tiêu."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

import numpy as np
import pandas as pd
from sklearn.isotonic import IsotonicRegression

from ml.rba import metrics as M

TAIL_FLOOR = 1e-7

Gate = Callable[[pd.DataFrame], np.ndarray]
Scorer = Callable[[pd.DataFrame], np.ndarray]


def gate_success(frame: pd.DataFrame) -> np.ndarray:
    """Chiếm tài khoản chỉ xảy ra sau khi qua bước mật khẩu."""
    return frame["cur_success"].to_numpy(dtype=float) == 1.0


def gate_success_with_history(frame: pd.DataFrame) -> np.ndarray:
    return (frame["cur_success"].to_numpy(dtype=float) == 1.0) & (frame["u_n_success"].to_numpy(dtype=float) >= 1.0)


@dataclass
class EcdfCalibrator:
    reference: M.NegativeReference

    @classmethod
    def fit(cls, scores: np.ndarray, weights: np.ndarray | None = None) -> "EcdfCalibrator":
        scores = np.asarray(scores, dtype=float)
        weights = np.ones(len(scores)) if weights is None else np.asarray(weights, dtype=float)
        return cls(M.NegativeReference.build(scores, weights))

    def tail(self, scores: np.ndarray) -> np.ndarray:
        return np.maximum(self.reference.fpr_at(np.asarray(scores, dtype=float)), TAIL_FLOOR)


@dataclass
class Component:
    name: str
    scorer: Scorer
    calibrator: EcdfCalibrator
    gate: Gate | None = None


class HybridMinTail:
    """Điểm bằng -log10 của xác suất đuôi nhỏ nhất giữa các bộ phát hiện."""

    def __init__(self, components: list[Component]):
        self.components = components

    def _tails(self, frame: pd.DataFrame) -> np.ndarray:
        columns = []
        for component in self.components:
            tail = component.calibrator.tail(component.scorer(frame))
            if component.gate is not None:
                tail = np.where(component.gate(frame), tail, 1.0)
            columns.append(tail)
        return np.column_stack(columns)

    def __call__(self, frame: pd.DataFrame) -> np.ndarray:
        return -np.log10(self._tails(frame).min(axis=1))

    def triggered_by(self, frame: pd.DataFrame) -> np.ndarray:
        names = np.array([c.name for c in self.components])
        return names[self._tails(frame).argmin(axis=1)]

    def score_with_trigger(self, frame: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
        """Chạy một lần để không chấm cả ba mô hình hai lần."""
        tails = self._tails(frame)
        names = np.array([c.name for c in self.components])
        return -np.log10(tails.min(axis=1)), names[tails.argmin(axis=1)]


@dataclass
class IsotonicCalibrator:
    model: IsotonicRegression

    @classmethod
    def fit(cls, scores: np.ndarray, y: np.ndarray, weights: np.ndarray | None = None) -> "IsotonicCalibrator":
        model = IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds="clip", increasing=True)
        model.fit(np.asarray(scores, dtype=float), np.asarray(y, dtype=float), sample_weight=weights)
        return cls(model)

    def probability(self, scores: np.ndarray) -> np.ndarray:
        return self.model.predict(np.asarray(scores, dtype=float))


def reliability_table(prob: np.ndarray, y: np.ndarray, weights: np.ndarray, bins: int = 10) -> list[dict]:
    prob, y, weights = (np.asarray(a, dtype=float) for a in (prob, y, weights))
    order = np.argsort(prob, kind="mergesort")
    edges = np.linspace(0, len(prob), bins + 1).astype(int)
    rows = []
    for lo, hi in zip(edges[:-1], edges[1:]):
        idx = order[lo:hi]
        w = weights[idx]
        rows.append(
            {
                "predicted": float((prob[idx] * w).sum() / w.sum()),
                "observed": float((y[idx] * w).sum() / w.sum()),
                "weight_share": float(w.sum() / weights.sum()),
            }
        )
    return rows


def brier_score(prob: np.ndarray, y: np.ndarray, weights: np.ndarray) -> float:
    prob, y, weights = (np.asarray(a, dtype=float) for a in (prob, y, weights))
    return float((weights * (prob - y) ** 2).sum() / weights.sum())


def threshold_for_fpr(neg_scores: np.ndarray, neg_weights: np.ndarray, fpr_target: float) -> float:
    """Ngưỡng thấp nhất để FPR không vượt fpr_target trên tập âm tính."""
    ref = M.NegativeReference.build(np.asarray(neg_scores, dtype=float), np.asarray(neg_weights, dtype=float))
    return ref.exceeding_score(fpr_target)


def realized_rates(scores: np.ndarray, y: np.ndarray, weights: np.ndarray, threshold: float) -> dict:
    scores, y, weights = np.asarray(scores, dtype=float), np.asarray(y, dtype=bool), np.asarray(weights, dtype=float)
    flagged = scores > threshold
    neg_total = weights[~y].sum()
    pos_total = weights[y].sum()
    return {
        "fpr": float(weights[~y & flagged].sum() / neg_total) if neg_total > 0 else None,
        "recall": float(weights[y & flagged].sum() / pos_total) if pos_total > 0 else None,
    }
