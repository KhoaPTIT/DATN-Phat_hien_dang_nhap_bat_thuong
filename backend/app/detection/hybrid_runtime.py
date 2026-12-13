"""Nạp mô hình hybrid đang active và chấm điểm; lỗi nạp thì dùng hồ sơ dự phòng không có ML."""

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

_FALLBACK_PROFILE = HybridProfile(RuleWeights(), ActionBands(alert_at=40, step_up_at=65, lock_at=85), ml_calibration=None)


@dataclass(frozen=True)
class MlAssessment:
    probability: float | None
    component: str | None
    raw: float | None = None


NO_ML = MlAssessment(probability=None, component=None)


def _attach_fast_isolation_forests(scorer) -> None:
    """Bộ chấm nhanh cho kết quả trùng từng bit với sklearn, lệch thì giữ sklearn."""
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
        self.scorer = None
        self.model_name: str | None = None
        self.model_version: str | None = None

    @property
    def ml_available(self) -> bool:
        return self.scorer is not None and self.profile.ml_calibration is not None

    def load(self, db: Session) -> None:
        try:
            entry = get_active(db)
            if entry is None:
                logger.warning("model_registry chưa có phiên bản active, dùng hồ sơ dự phòng (chỉ luật + danh tiếng, không có ML)")
                return
            if entry.feature_signature is not None and entry.feature_signature != feature_signature():
                logger.warning(
                    "model_registry %s/%s train với feature_signature=%s nhưng mã hiện tại là %s, bỏ qua thành phần ML (đặc trưng đã đổi, cần train lại)",
                    entry.name, entry.version, entry.feature_signature, feature_signature(),
                )
                return
            scorer = joblib.load(entry.artifact_path)
            _attach_fast_isolation_forests(scorer)
            profile = HybridProfile.from_file(entry.profile_path) if entry.profile_path else HybridProfile(RuleWeights(), self.profile.bands, None)
            self.scorer, self.profile, self.model_name, self.model_version = scorer, profile, entry.name, entry.version
            logger.info("đã nạp mô hình hybrid %s/%s (ml_available=%s)", entry.name, entry.version, self.ml_available)
        except Exception:  # noqa: BLE001
            logger.exception("lỗi khi nạp mô hình hybrid, dùng hồ sơ dự phòng (chỉ luật + danh tiếng)")

    def ml_assessment(self, features: dict[str, float] | None) -> MlAssessment:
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
            logger.exception("lỗi khi chấm điểm ML, bỏ qua thành phần ML cho lần thử này")
            return NO_ML

    def ml_geo_probability(self, margin: float | None, slope: float | None) -> float | None:
        """Neo theo ngưỡng nhóm để việc nới ngưỡng riêng vẫn có tác dụng."""
        if margin is None or slope is None:
            return None
        try:
            return geo_probability(margin, slope, self.profile.bands)
        except Exception:  # noqa: BLE001
            logger.exception("lỗi khi đổi điểm tầng 3 sang xác suất, bỏ qua nguồn ml_geo cho lần thử này")
            return None

    def ml_probability(self, features: dict[str, float] | None) -> float | None:
        return self.ml_assessment(features).probability

    def ml_component(self, features: dict[str, float] | None) -> str | None:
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
        """Ngưỡng nới riêng chỉ đổi hành động, không đổi điểm; hàm không bao giờ raise."""
        effective_bands = bands if bands is not None else self.profile.bands
        try:
            ml_probability = (ml if ml is not None else self.ml_assessment(features)).probability
        except Exception:  # noqa: BLE001
            ml_probability = None
        try:
            return combine_risk(
                ml_probability=ml_probability, hits=hits, weights=self.profile.weights, bands=effective_bands,
                ml_geo_probability=ml_geo, ml_geo_label=ml_geo_label, password_ok=password_ok,
            )
        except Exception:  # noqa: BLE001
            logger.exception("lỗi khi gộp điểm hybrid, coi như không có bằng chứng nào")
            return combine_risk(ml_probability=None, hits=(), weights=RuleWeights(), bands=effective_bands)


_engine: HybridEngine | None = None


def get_engine() -> HybridEngine:
    global _engine
    if _engine is None:
        _engine = HybridEngine()
    return _engine


def load_at_startup(db: Session) -> HybridEngine:
    engine = get_engine()
    engine.load(db)
    return engine
