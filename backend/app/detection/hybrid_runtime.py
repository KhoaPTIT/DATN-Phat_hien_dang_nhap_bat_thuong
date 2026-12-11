"""Nạp mô hình hybrid đang active trong `model_registry` và chấm điểm cho luồng thật.

Lỗi nạp chỉ ghi log và dùng `_FALLBACK_PROFILE` không có ML; `evaluate` không bao giờ raise.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Iterable

import joblib
from sqlalchemy.orm import Session

from app.detection.engine.types import RuleHit
from app.detection.hybrid import ActionBands, HybridProfile, RiskResult, RuleWeights, combine_risk, geo_probability
from app.detection.model_registry import get_active
from ml.rba.features import feature_signature

logger = logging.getLogger("hybrid_runtime")

# Dùng khi chưa nạp được hồ sơ hiệu chỉnh: ngưỡng rộng, trọng số luật mặc định.
_FALLBACK_PROFILE = HybridProfile(RuleWeights(), ActionBands(alert_at=40, step_up_at=65, lock_at=85), ml_calibration=None)


@dataclass(frozen=True)
class MlAssessment:
    """Xác suất đã hiệu chỉnh và thành phần `HybridMinTail` dẫn đầu (`None` = không có bằng chứng).

    `raw` là điểm thô trước khi trừ độ lệch miền, dùng để theo dõi sức khoẻ mô hình.
    """

    probability: float | None
    component: str | None
    raw: float | None = None


NO_ML = MlAssessment(probability=None, component=None)


def _attach_fast_isolation_forests(scorer) -> None:
    """Thay Isolation Forest bằng bộ chấm nhanh cho kết quả trùng từng bit với sklearn; thành phần nào lệch thì giữ sklearn."""
    from ml.fast_iforest import build_verified

    for component in getattr(scorer, "components", ()):
        forest = getattr(component.scorer, "forest_", None)
        if forest is not None:
            fast = build_verified(forest)
            if fast is not None:
                component.scorer._fast_forest = fast


class HybridEngine:
    def __init__(self) -> None:
        self.profile: HybridProfile = _FALLBACK_PROFILE
        self.scorer = None  # frame -> điểm thô của hybrid_cp2; None nếu chưa nạp
        self.model_name: str | None = None
        self.model_version: str | None = None

    @property
    def ml_available(self) -> bool:
        return self.scorer is not None and self.profile.ml_calibration is not None

    def load(self, db: Session) -> None:
        """Nạp phiên bản active trong `model_registry`. Lỗi thì giữ trạng thái trước đó, không raise."""
        try:
            entry = get_active(db)
            if entry is None:
                logger.warning("model_registry chưa có phiên bản active — dùng hồ sơ dự phòng (chỉ luật + danh tiếng, không có ML)")
                return
            if entry.feature_signature is not None and entry.feature_signature != feature_signature():
                logger.warning(
                    "model_registry %s/%s train với feature_signature=%s nhưng mã hiện tại là %s — bỏ qua thành phần ML (đặc trưng đã đổi, cần train lại)",
                    entry.name, entry.version, entry.feature_signature, feature_signature(),
                )
                return
            scorer = joblib.load(entry.artifact_path)
            _attach_fast_isolation_forests(scorer)
            profile = HybridProfile.from_file(entry.profile_path) if entry.profile_path else HybridProfile(RuleWeights(), self.profile.bands, None)
            self.scorer, self.profile, self.model_name, self.model_version = scorer, profile, entry.name, entry.version
            logger.info("đã nạp mô hình hybrid %s/%s (ml_available=%s)", entry.name, entry.version, self.ml_available)
        except Exception:  # noqa: BLE001 - không được chặn khởi động ứng dụng vì mô hình lỗi
            logger.exception("lỗi khi nạp mô hình hybrid — dùng hồ sơ dự phòng (chỉ luật + danh tiếng)")

    def ml_assessment(self, features: dict[str, float] | None) -> MlAssessment:
        """Xác suất đã hiệu chỉnh và thành phần dẫn đầu; lỗi trả `NO_ML`."""
        if features is None or not self.ml_available:
            return NO_ML
        try:
            import pandas as pd

            frame = pd.DataFrame([features])
            if hasattr(self.scorer, "score_with_trigger"):
                raw_scores, names = self.scorer.score_with_trigger(frame)
                raw, component = raw_scores[0], str(names[0])
            else:
                raw, component = self.scorer(frame)[0], None
            success = features.get("cur_success") == 1.0
            return MlAssessment(probability=self.profile.ml_probability(float(raw), success), component=component, raw=float(raw))
        except Exception:  # noqa: BLE001
            logger.exception("lỗi khi chấm điểm ML — bỏ qua thành phần ML cho lần thử này")
            return NO_ML

    def ml_geo_probability(self, margin: float | None, slope: float | None) -> float | None:
        """Biên độ của mô hình địa lý-thời gian -> xác suất `ml_geo`.

        Neo theo ngưỡng nhóm, không theo ngưỡng nới riêng, để việc nới ngưỡng vẫn có tác dụng.
        """
        if margin is None or slope is None:
            return None
        try:
            return geo_probability(margin, slope, self.profile.bands)
        except Exception:  # noqa: BLE001
            logger.exception("lỗi khi đổi điểm tầng 3 sang xác suất — bỏ qua nguồn ml_geo cho lần thử này")
            return None

    def ml_probability(self, features: dict[str, float] | None) -> float | None:
        """Xác suất tấn công đã hiệu chỉnh từ 50 đặc trưng RBA; `None` nếu thiếu đặc trưng hoặc mô hình chưa sẵn sàng."""
        return self.ml_assessment(features).probability

    def ml_component(self, features: dict[str, float] | None) -> str | None:
        """Thành phần `HybridMinTail` có xác suất đuôi nhỏ nhất; `None` nếu không chấm được."""
        return self.ml_assessment(features).component

    def evaluate(
        self,
        features: dict[str, float] | None,
        hits: Iterable[RuleHit],
        *,
        bands: ActionBands | None = None,
        ml: MlAssessment | None = None,
        ml_geo: float | None = None,
        ml_geo_label: str | None = None,
        password_ok: bool | None = None,
    ) -> RiskResult:
        """Điểm 0-100 và hành động cho một lần thử; không raise.

        `bands`: ngưỡng nới riêng cho tài khoản, chỉ đổi hành động, không đổi điểm.
        `ml`: kết quả `ml_assessment` đã tính sẵn để không chạy mô hình hai lần.
        `password_ok`: `None` thì không áp chính sách theo mật khẩu.
        """
        effective_bands = bands if bands is not None else self.profile.bands
        try:
            ml_probability = (ml if ml is not None else self.ml_assessment(features)).probability
        except Exception:  # noqa: BLE001 - phòng hờ kép, ml_assessment() đã tự bắt lỗi nhưng không đánh đổi độ an toàn
            ml_probability = None
        try:
            return combine_risk(
                ml_probability=ml_probability, hits=hits, weights=self.profile.weights, bands=effective_bands,
                ml_geo_probability=ml_geo, ml_geo_label=ml_geo_label, password_ok=password_ok,
            )
        except Exception:  # noqa: BLE001 - combine_risk là hàm thuần không nên lỗi, nhưng "không bao giờ raise" là bất biến của cả pipeline
            logger.exception("lỗi khi gộp điểm hybrid — coi như không có bằng chứng nào")
            return combine_risk(ml_probability=None, hits=(), weights=RuleWeights(), bands=effective_bands)


_engine: HybridEngine | None = None


def get_engine() -> HybridEngine:
    """Singleton trong tiến trình, nạp ở lần gọi đầu nếu `load_at_startup` chưa chạy."""
    global _engine
    if _engine is None:
        _engine = HybridEngine()
    return _engine


def load_at_startup(db: Session) -> HybridEngine:
    engine = get_engine()
    engine.load(db)
    return engine
