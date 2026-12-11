"""Nạp mô hình theo model_registry, rơi về hồ sơ dự phòng khi thiếu/lỗi/lệch, evaluate() không bao giờ raise."""

import joblib
import pytest

from app.detection import hybrid_runtime, model_registry
from app.detection.hybrid import ActionBands, geo_probability
from app.detection.hybrid.calibration import HybridProfile, MonotonicCalibrator, RuleWeights
from app.models import ModelRegistryEntry


def _scorer_half(frame):
    """Hàm đặt tên vì lambda không pickle được."""
    return [0.5] * len(frame)


def _scorer_high(frame):
    return [0.9] * len(frame)


@pytest.fixture()
def engine():
    return hybrid_runtime.HybridEngine()


def test_a_fresh_engine_starts_on_the_fallback_profile_with_ml_unavailable(engine):
    assert engine.ml_available is False
    assert engine.profile.ml_calibration is None
    result = engine.evaluate(None, [])
    assert result.action == "allow" and result.ml_probability is None


def test_load_uses_the_fallback_when_nothing_is_registered(db_session, engine):
    engine.load(db_session)
    assert engine.ml_available is False and engine.model_name is None


def test_load_succeeds_against_the_real_registered_artifacts(db_session, engine):
    model_registry.ensure_registered(db_session)
    engine.load(db_session)
    assert engine.ml_available is True and engine.model_name == "hybrid_cp2" and engine.model_version == "cp2"
    assert engine.profile.ml_calibration is not None and len(engine.profile.weights.entries) > 0


def test_load_falls_back_safely_when_the_artifact_file_is_missing(db_session, engine, tmp_path):
    db_session.add(ModelRegistryEntry(name="hybrid_cp2", version="broken", artifact_path=str(tmp_path / "khong_co.joblib"), is_active=True))
    db_session.commit()
    engine.load(db_session)
    assert engine.ml_available is False  # lỗi joblib.load thì giữ hồ sơ dự phòng


def test_load_skips_ml_when_the_feature_signature_does_not_match(db_session, engine, tmp_path):
    fake_scorer_path = tmp_path / "fake.joblib"
    joblib.dump(_scorer_half, fake_scorer_path)
    db_session.add(ModelRegistryEntry(name="hybrid_cp2", version="stale", artifact_path=str(fake_scorer_path), feature_signature="lech-phien-ban", is_active=True))
    db_session.commit()
    engine.load(db_session)
    assert engine.ml_available is False and engine.scorer is None


def test_load_accepts_a_registry_row_without_a_profile_path(db_session, engine, tmp_path):
    fake_scorer_path = tmp_path / "fake2.joblib"
    joblib.dump(_scorer_high, fake_scorer_path)
    db_session.add(ModelRegistryEntry(name="hybrid_cp2", version="noprofile", artifact_path=str(fake_scorer_path), profile_path=None, is_active=True))
    db_session.commit()
    engine.load(db_session)
    assert engine.scorer is not None and engine.profile.ml_calibration is None  # không có hồ sơ hiệu chỉnh thì không có thành phần ML
    assert engine.ml_probability({"x": 1.0}) is None


def test_ml_probability_returns_none_without_features_or_without_ml(engine):
    assert engine.ml_probability(None) is None
    assert engine.ml_probability({"a": 1.0}) is None  # ml_available vẫn False


def test_ml_probability_swallows_scorer_errors(engine):
    def boom(frame):
        raise RuntimeError("lỗi mô hình")

    engine.scorer = boom
    engine.profile = HybridProfile(RuleWeights(), ActionBands(10, 50, 90), MonotonicCalibrator((0.0, 1.0), (0.0, 1.0)))
    assert engine.ml_probability({"a": 1.0}) is None


def test_evaluate_combines_ml_probability_with_hits_when_available(engine):
    engine.scorer = lambda frame: [3.0] * len(frame)
    engine.profile = HybridProfile(RuleWeights(), ActionBands(alert_at=10, step_up_at=50, lock_at=90), MonotonicCalibrator((0.0, 5.0), (0.0, 1.0)))
    result = engine.evaluate({"a": 1.0}, [])
    assert result.ml_probability == pytest.approx(0.6) and result.score == 60 and result.action == "step_up"


def test_evaluate_uses_the_group_default_bands_when_no_override_is_given(engine):
    engine.scorer = lambda frame: [3.0] * len(frame)
    engine.profile = HybridProfile(RuleWeights(), ActionBands(alert_at=10, step_up_at=50, lock_at=90), MonotonicCalibrator((0.0, 5.0), (0.0, 1.0)))
    result = engine.evaluate({"a": 1.0}, [])
    assert result.score == 60 and result.action == "step_up"  # ngưỡng mặc định của profile: [50,90) -> step_up


def test_evaluate_uses_a_per_user_bands_override_when_given(engine):
    """Ngưỡng riêng đã nới (step_up_at = 65) làm điểm 60 chỉ còn `alert`."""
    engine.scorer = lambda frame: [3.0] * len(frame)
    engine.profile = HybridProfile(RuleWeights(), ActionBands(alert_at=10, step_up_at=50, lock_at=90), MonotonicCalibrator((0.0, 5.0), (0.0, 1.0)))
    looser_bands = ActionBands(alert_at=20, step_up_at=65, lock_at=90)
    result = engine.evaluate({"a": 1.0}, [], bands=looser_bands)
    assert result.score == 60 and result.action == "alert"


def test_evaluate_falls_back_to_no_evidence_when_combining_the_real_hits_blows_up(engine, monkeypatch):
    """combine_risk lỗi với bằng chứng thật thì evaluate() gọi lại với hits=() thay vì raise."""
    real_combine_risk = hybrid_runtime.combine_risk

    def flaky(*, hits, **kwargs):
        if tuple(hits):
            raise RuntimeError("lỗi giả lập khi có bằng chứng")
        return real_combine_risk(hits=hits, **kwargs)

    monkeypatch.setattr("app.detection.hybrid_runtime.combine_risk", flaky)
    result = engine.evaluate(None, [object()])
    assert result.score == 0 and result.action == "allow"  # rơi về "không có bằng chứng nào", không raise


def test_singleton_get_engine_returns_the_same_instance():
    a, b = hybrid_runtime.get_engine(), hybrid_runtime.get_engine()
    assert a is b


def test_ml_geo_probability_is_none_when_there_is_nothing_to_score(engine):
    assert engine.ml_geo_probability(None, 48.0) is None  # tầng 3 chưa nạp được
    assert engine.ml_geo_probability(0.05, None) is None  # mô hình cũ không có độ dốc


def test_ml_geo_probability_anchors_on_the_group_bands(engine):
    """Neo theo ngưỡng nhóm, không theo ngưỡng nới riêng, để nới ngưỡng vẫn giảm được cảnh báo."""
    engine.profile = HybridProfile(RuleWeights(), ActionBands(alert_at=32, step_up_at=58, lock_at=70), None)
    assert engine.ml_geo_probability(0.0, 48.0) == pytest.approx(0.32)
    assert engine.ml_geo_probability(0.0, 48.0) == pytest.approx(geo_probability(0.0, 48.0, engine.profile.bands))

    looser = ActionBands(alert_at=40, step_up_at=65, lock_at=85)
    result = engine.evaluate(None, [], bands=looser, ml_geo=engine.ml_geo_probability(0.01, 48.0))
    assert result.action == "allow"  # ngưỡng riêng đã nới thì không còn cảnh báo


def test_evaluate_passes_the_geo_source_and_its_label_through(engine):
    result = engine.evaluate(None, [], ml_geo=0.5, ml_geo_label="mô hình địa lý-thời gian: vị trí mới ↑")
    assert result.ml_geo_probability == 0.5 and result.score == 50
    assert [(c.source, c.label) for c in result.contributions] == [("ml_geo", "mô hình địa lý-thời gian: vị trí mới ↑")]


def test_ml_component_returns_none_without_features_or_without_ml(engine):
    assert engine.ml_component(None) is None
    assert engine.ml_component({"a": 1.0}) is None  # ml_available vẫn False


def test_ml_component_swallows_errors_from_a_scorer_without_triggered_by(engine):
    """Scorer không có `.triggered_by()` thì `ml_component` trả None, không raise."""
    engine.scorer = lambda frame: [3.0] * len(frame)
    engine.profile = HybridProfile(RuleWeights(), ActionBands(10, 50, 90), MonotonicCalibrator((0.0, 5.0), (0.0, 1.0)))
    assert engine.ml_component({"a": 1.0}) is None


def test_ml_component_against_the_real_trained_model_returns_a_known_component_name(db_session, engine):
    """Với `hybrid_cp2` thật, `triggered_by` trả tên một trong ba thành phần của `HybridMinTail`."""
    from ml.rba.explain import COMPONENT_LABELS
    from ml.rba.features import FEATURE_NAMES

    model_registry.ensure_registered(db_session)
    engine.load(db_session)
    assert engine.ml_available is True

    features = {name: 0.0 for name in FEATURE_NAMES}
    component = engine.ml_component(features)
    assert component in COMPONENT_LABELS


def test_loading_the_real_model_accelerates_its_isolation_forest_without_changing_the_assessment(db_session, engine):
    """Bộ chấm Isolation Forest nhanh phải cho cùng xác suất và thành phần như sklearn."""
    import numpy as np

    from ml.rba.features import FEATURE_NAMES

    model_registry.ensure_registered(db_session)
    engine.load(db_session)
    forest_component = next(c for c in engine.scorer.components if hasattr(c.scorer, "forest_"))
    assert getattr(forest_component.scorer, "_fast_forest", None) is not None

    rng = np.random.default_rng(3)
    for _ in range(20):
        features = {name: float(v) for name, v in zip(FEATURE_NAMES, rng.normal(scale=2.0, size=len(FEATURE_NAMES)))}
        fast = engine.ml_assessment(features)
        fast_forest = forest_component.scorer._fast_forest
        del forest_component.scorer._fast_forest  # quay về sklearn gốc để so
        try:
            slow = engine.ml_assessment(features)
        finally:
            forest_component.scorer._fast_forest = fast_forest
        assert fast == slow


def test_the_domain_shift_is_subtracted_only_for_successful_logins(engine):
    """Chỉ lần thành công bị trừ độ lệch miền; `raw` giữ nguyên điểm gốc."""
    from app.detection.hybrid import MlDomainShift

    engine.scorer = lambda frame: [3.0] * len(frame)
    engine.profile = HybridProfile(
        RuleWeights(), ActionBands(10, 50, 90), MonotonicCalibrator((0.0, 5.0), (0.0, 1.0)), MlDomainShift(success=2.0, failure=0.0),
    )
    success, failure = engine.ml_assessment({"cur_success": 1.0}), engine.ml_assessment({"cur_success": 0.0})
    assert success.probability == pytest.approx(0.2) and success.raw == pytest.approx(3.0)
    assert failure.probability == pytest.approx(0.6)
