"""Bộ gộp hybrid risk engine: noisy-OR, gộp luật/danh tiếng/ML thành điểm 0-100 và hành động, giải thích.
hành động tối thiểu của luật xác định (`RuleSpec.min_action`), thay cơ chế "luật ghi đè" riêng của blocklist.
nguồn thứ hai của nhóm ML (`ml_geo`, mô hình địa lý-thời gian), gộp với `hybrid_cp2` bằng max."""

import math

import pytest

from app.detection.engine.registry import CATEGORIES, REGISTRY, RuleSpec
from app.detection.engine.types import RuleHit
from app.detection.hybrid.calibration import ActionBands, RuleWeightEntry, RuleWeights
from app.detection.hybrid.combine import GEO_LABEL, REPUTATION_CATEGORY, combine_risk, noisy_or

BANDS = ActionBands(alert_at=20, step_up_at=50, lock_at=85)


def hit(rule_id: str, weight_hint: str = "", mode: str = "enforce") -> RuleHit:
    return RuleHit(rule_id=rule_id, severity="high", message=f"đã khớp {rule_id}{weight_hint}", evidence={}, mode=mode, techniques=())


def weights(entries: dict[str, float], default=0.05) -> RuleWeights:
    return RuleWeights({rule_id: RuleWeightEntry(w, True, 100) for rule_id, w in entries.items()}, default)


def spec(rule_id: str, min_action: str | None, category: str = "Đoán và dò mật khẩu") -> RuleSpec:
    """Luật giả trong sổ đăng ký riêng: kiểm cơ chế `min_action` mà không phụ thuộc mức đang đặt cho luật thật ( sẽ chốt lại)."""
    return RuleSpec(
        id=rule_id, title=f"luật {rule_id}", category=category, severity="high", techniques=(), description="", params=(), needs=(),
        default_mode="enforce", evaluate=lambda ctx: None, min_action=min_action,
    )


CUSTOM = {s.id: s for s in (spec("evidence_only", None), spec("forces_alert", "alert"), spec("forces_step_up", "step_up"), spec("forces_lock", "lock", REPUTATION_CATEGORY))}


# ------------------------------------------------------------------------------------------------ noisy_or


def test_noisy_or_matches_the_hand_computed_formula():
    assert noisy_or([0.5, 0.5]) == pytest.approx(0.75)  # 1 - 0.5*0.5
    assert noisy_or([0.1, 0.2, 0.3]) == pytest.approx(1 - 0.9 * 0.8 * 0.7)
    assert noisy_or([]) == 0.0 and noisy_or([None, None]) == 0.0
    assert noisy_or([None, 0.4]) == pytest.approx(0.4)  # None bị bỏ qua, không phải "chắc chắn không" (0.0 sẽ giữ nguyên 0.4 khác đi)
    assert noisy_or([1.0, 0.9]) == pytest.approx(1.0)  # một bằng chứng chắc chắn -> kết quả chắc chắn


def test_noisy_or_decomposes_additively_in_log_space_regardless_of_order():
    """log(1 - P) = Σ log(1 - p_i): kiểm tra tính chất mà docstring của noisy_or khẳng định, không phụ thuộc thứ tự."""
    probs = [0.1, 0.37, 0.02, 0.6]
    total = noisy_or(probs)
    assert math.log(1 - total) == pytest.approx(sum(math.log(1 - p) for p in probs))
    assert noisy_or(probs) == pytest.approx(noisy_or(list(reversed(probs))))


def test_noisy_or_clamps_out_of_range_probabilities():
    assert noisy_or([-1.0]) == 0.0 and noisy_or([2.0]) == pytest.approx(1.0)


# ------------------------------------------------------------------------------------------------ combine_risk: cơ bản


def test_ml_alone_maps_straight_through_to_the_score():
    result = combine_risk(ml_probability=0.5, hits=[], weights=weights({}), bands=BANDS)
    assert result.score == 50 and result.action == "step_up" and result.rule_probability == 0.0 and result.reputation_probability == 0.0
    assert [c.source for c in result.contributions] == ["ml"] and result.overridden_by is None


def test_no_ml_and_no_hits_gives_an_all_clear():
    result = combine_risk(ml_probability=None, hits=[], weights=weights({}), bands=BANDS)
    assert (result.score, result.action, result.probability, result.contributions) == (0, "allow", 0.0, ())


def test_rules_and_ml_combine_via_noisy_or_and_action_follows_the_score():
    result = combine_risk(ml_probability=0.2, hits=[hit("brute_force")], weights=weights({"brute_force": 0.5}), bands=BANDS)
    assert result.probability == pytest.approx(1 - 0.8 * 0.5) and result.score == 60 and result.action == "step_up"
    assert result.rule_probability == pytest.approx(0.5) and result.ml_probability == 0.2


def test_the_two_models_combine_by_max_not_noisy_or():
    """`Hybrid_cp2` và mô hình địa lý-thời gian cùng thấy "thiết bị/vị trí mới", noisy-OR sẽ đếm một tín hiệu hai
    lần. Nhóm ML lấy max; mô hình thua vẫn được liệt kê để giải thích nhưng không đổi điểm."""
    result = combine_risk(ml_probability=0.3, hits=[], weights=weights({}), bands=BANDS, ml_geo_probability=0.2)
    assert result.probability == pytest.approx(0.3) and result.ml_probability == 0.3 and result.ml_geo_probability == 0.2
    assert [c.source for c in result.contributions] == ["ml", "ml_geo"] and {c.group for c in result.contributions} == {"ml"}

    result = combine_risk(ml_probability=0.1, hits=[], weights=weights({}), bands=BANDS, ml_geo_probability=0.35)
    assert result.probability == pytest.approx(0.35) and result.contributions[0].source == "ml_geo"


def test_the_geo_model_still_combines_with_rules_via_noisy_or():
    result = combine_risk(ml_probability=0.1, hits=[hit("brute_force")], weights=weights({"brute_force": 0.32}), bands=BANDS, ml_geo_probability=0.38)
    assert result.probability == pytest.approx(1 - (1 - 0.38) * (1 - 0.32))


def test_the_geo_model_alone_counts_when_the_rba_model_is_unavailable():
    result = combine_risk(ml_probability=None, hits=[], weights=weights({}), bands=BANDS, ml_geo_probability=0.4)
    assert result.probability == pytest.approx(0.4) and result.score == 40 and result.ml_probability is None


def test_the_geo_label_defaults_and_can_carry_the_deviating_features():
    default = combine_risk(ml_probability=None, hits=[], weights=weights({}), bands=BANDS, ml_geo_probability=0.4)
    assert default.contributions[0].label == GEO_LABEL
    labelled = combine_risk(ml_probability=None, hits=[], weights=weights({}), bands=BANDS, ml_geo_probability=0.4, ml_geo_label="x: vị trí mới ↑")
    assert labelled.contributions[0].label == "x: vị trí mới ↑"


def test_an_unknown_rule_id_falls_back_to_the_default_weight():
    result = combine_risk(ml_probability=None, hits=[hit("brute_force")], weights=weights({}, default=0.3), bands=BANDS)
    assert result.rule_probability == pytest.approx(0.3) and result.score == 30


# ------------------------------------------------------------------------------------------------ nhóm luật vs danh tiếng


def test_reputation_and_other_rules_are_combined_separately_then_merged():
    reputation_rule = next(rid for rid, spec in REGISTRY.items() if spec.category == REPUTATION_CATEGORY)
    other_rule = next(rid for rid, spec in REGISTRY.items() if spec.category != REPUTATION_CATEGORY)
    result = combine_risk(ml_probability=None, hits=[hit(reputation_rule), hit(other_rule)], weights=weights({reputation_rule: 0.4, other_rule: 0.6}), bands=BANDS)
    assert result.reputation_probability == pytest.approx(0.4) and result.rule_probability == pytest.approx(0.6)
    assert result.probability == pytest.approx(1 - 0.6 * 0.4)
    groups = {c.source: c.group for c in result.contributions}
    assert groups[reputation_rule] == "reputation" and groups[other_rule] == "rule"


def test_reputation_rules_describe_one_ip_so_the_group_takes_the_max_not_noisy_or():
    """VPN thuê máy chủ ở trung tâm dữ liệu khớp cả `vpn_ip` lẫn `datacenter_ip`, một sự thật về IP, không phải hai."""
    result = combine_risk(ml_probability=None, hits=[hit("vpn_ip"), hit("datacenter_ip")], weights=weights({"vpn_ip": 0.2, "datacenter_ip": 0.3}), bands=BANDS)
    assert result.reputation_probability == pytest.approx(0.3) and result.score == 30
    assert {c.source for c in result.contributions} == {"vpn_ip", "datacenter_ip"}  # bên thua vẫn được liệt kê để giải thích


def test_reputation_category_constant_is_a_real_registry_category():
    assert REPUTATION_CATEGORY in CATEGORIES
    assert {rid for rid, spec in REGISTRY.items() if spec.category == REPUTATION_CATEGORY} == {
        "tor_exit", "datacenter_ip", "vpn_ip", "blocklist_hit", "anonymizer_new_device",  # Luật kết hợp cùng nhóm (gộp bằng max)
    }


def test_two_rules_in_the_same_group_combine_via_noisy_or_not_just_the_max():
    result = combine_risk(ml_probability=None, hits=[hit("brute_force"), hit("credential_stuffing")], weights=weights({"brute_force": 0.3, "credential_stuffing": 0.3}), bands=BANDS)
    assert result.rule_probability == pytest.approx(1 - 0.7 * 0.7) and result.rule_probability > 0.3  # nhiều hơn từng luật riêng lẻ


# ------------------------------------------------------------------------------------------------ hành động tối thiểu


def test_a_rule_with_a_min_action_forces_that_action_whatever_its_weight():
    """Trọng số 1% một mình chỉ cho điểm 1 (allow), luật xác định vẫn phải tự cảnh báo được: đúng lý do tồn tại."""
    result = combine_risk(ml_probability=None, hits=[hit("forces_alert")], weights=weights({"forces_alert": 0.01}), bands=BANDS, registry=CUSTOM)
    assert result.action == "alert" and result.overridden_by == "forces_alert"
    assert result.probability == pytest.approx(0.01)  # xác suất của bằng chứng không bị nâng, chỉ điểm hiển thị bị nâng
    assert result.score == BANDS.alert_at  # nâng lên ngưỡng thấp nhất của hành động, để điểm và hành động không mâu thuẫn


def test_lock_as_a_min_action_replaces_the_old_blocklist_override():
    result = combine_risk(ml_probability=0.01, hits=[hit("forces_lock")], weights=weights({"forces_lock": 0.01}), bands=BANDS, registry=CUSTOM)
    assert result.action == "lock" and result.overridden_by == "forces_lock" and result.score == BANDS.lock_at


def test_a_min_action_never_lowers_what_the_score_already_reached():
    result = combine_risk(ml_probability=0.9, hits=[hit("forces_alert")], weights=weights({"forces_alert": 0.1}), bands=BANDS, registry=CUSTOM)
    assert result.action == "lock" and result.overridden_by is None  # điểm 91 tự đạt lock, luật không phải lý do
    assert result.score == round(100 * (1 - 0.1 * 0.9))


def test_the_heaviest_min_action_wins_when_several_rules_force():
    hits = [hit("forces_alert"), hit("forces_step_up"), hit("evidence_only")]
    result = combine_risk(ml_probability=None, hits=hits, weights=weights({}, default=0.0), bands=BANDS, registry=CUSTOM)
    assert result.action == "step_up" and result.overridden_by == "forces_step_up" and result.score == BANDS.step_up_at


def test_shadow_hits_count_as_evidence_but_never_force_an_action():
    """Định nghĩa mới của shadow, vẫn là bằng chứng có trọng số, nhưng không tự ép hành động."""
    shadow = combine_risk(ml_probability=None, hits=[hit("forces_lock", mode="shadow")], weights=weights({"forces_lock": 0.3}), bands=BANDS, registry=CUSTOM)
    assert shadow.reputation_probability == pytest.approx(0.3) and shadow.score == 30 and shadow.action == "alert"  # theo điểm
    assert shadow.overridden_by is None


def test_rules_without_a_min_action_only_ever_contribute_their_weight():
    result = combine_risk(ml_probability=None, hits=[hit("evidence_only")], weights=weights({"evidence_only": 0.1}), bands=BANDS, registry=CUSTOM)
    assert result.action == "allow" and result.score == 10 and result.overridden_by is None


def test_the_real_registry_ships_the_min_actions_settled_by_mr25():
    """ Chốt bằng số đo báo nhầm trên bộ kịch bản có nhãn (docs/rule-recalibration.md): giữ cả năm mức tạm thời.
    Đổi mức thì sửa cả test này."""
    forcing = {rule_id: s.min_action for rule_id, s in REGISTRY.items() if s.min_action is not None}
    assert forcing == {
        "brute_force": "alert", "credential_stuffing": "alert", "impossible_travel": "alert",
        "success_after_failures": "step_up", "blocklist_hit": "lock",
        "password_spray_slow": "alert",  # Chỉ phạm vi IP, kèm điều kiện tỉ lệ thành công
        "otp_guessing": "lock", "blocked_retry": "step_up",  #
        "anonymizer_new_device": "step_up",  #
    }


def test_a_hit_that_may_not_force_is_still_weighted_evidence():
    """Lần khớp `forces=False` (phạm vi ASN) góp trọng số như thường nhưng không ép hành động tối thiểu của luật."""
    wide = RuleHit("credential_stuffing", "high", "", {"scope": "asn"}, "enforce", (), False)
    narrow = RuleHit("credential_stuffing", "high", "", {"scope": "ip"}, "enforce", (), True)
    w = weights({"credential_stuffing": 0.1})
    assert combine_risk(ml_probability=None, hits=[wide], weights=w, bands=BANDS).action == "allow"
    assert combine_risk(ml_probability=None, hits=[wide], weights=w, bands=BANDS).rule_probability == pytest.approx(0.1)
    forced = combine_risk(ml_probability=None, hits=[narrow], weights=w, bands=BANDS)
    assert forced.action == "alert" and forced.overridden_by == "credential_stuffing"


# ------------------------------------------------------------------------------------------------ giải thích, trùng lặp, dữ liệu tuỳ ý


def test_contributions_are_sorted_by_weight_descending_including_ml():
    result = combine_risk(ml_probability=0.9, hits=[hit("brute_force"), hit("credential_stuffing")], weights=weights({"brute_force": 0.95, "credential_stuffing": 0.1}), bands=BANDS)
    assert [c.source for c in result.contributions] == ["brute_force", "ml", "credential_stuffing"]


def test_a_duplicated_hit_for_the_same_rule_is_only_counted_once():
    result = combine_risk(ml_probability=None, hits=[hit("brute_force"), hit("brute_force")], weights=weights({"brute_force": 0.4}), bands=BANDS)
    assert result.rule_probability == pytest.approx(0.4) and len(result.contributions) == 1


def test_shadow_mode_hits_still_count_as_evidence():
    """Shadow vẫn là bằng chứng có trọng số (chỉ không được ép hành động tối thiểu, luật này cũng không có mức nào)."""
    enforce = combine_risk(ml_probability=None, hits=[hit("country_hop", mode="enforce")], weights=weights({"country_hop": 0.3}), bands=BANDS)
    shadow = combine_risk(ml_probability=None, hits=[hit("country_hop", mode="shadow")], weights=weights({"country_hop": 0.3}), bands=BANDS)
    assert enforce.score == shadow.score == 30


def test_score_is_rounded_and_clamped_to_0_100():
    result = combine_risk(ml_probability=0.999, hits=[hit("brute_force")], weights=weights({"brute_force": 0.999}), bands=BANDS)
    assert 0 <= result.score <= 100


def test_a_custom_registry_can_be_passed_in_for_rules_outside_the_default_one():
    from app.detection.engine.registry import RuleSpec

    custom = {"trap": RuleSpec(id="trap", title="bẫy", category=REPUTATION_CATEGORY, severity="high", techniques=(), description="", params=(), needs=(), default_mode="enforce", evaluate=lambda ctx: None)}
    result = combine_risk(ml_probability=None, hits=[hit("trap")], weights=weights({"trap": 0.7}), bands=BANDS, registry=custom)
    assert result.reputation_probability == pytest.approx(0.7) and result.rule_probability == 0.0


# ------------------------------------------------------------------------------------------------ mật khẩu đúng: tối đa xác thực thêm


def test_a_correct_password_is_challenged_with_an_otp_instead_of_locked_when_only_the_score_says_lock():
    """Chủ tài khoản gõ sai vài lần rồi nhập đúng: điểm cao nhưng không có bằng chứng mạnh, nên chỉ hỏi OTP."""
    locked = combine_risk(ml_probability=0.9, hits=[], weights=weights({}), bands=BANDS)
    challenged = combine_risk(ml_probability=0.9, hits=[], weights=weights({}), bands=BANDS, password_ok=True)

    assert locked.action == "lock" and locked.downgraded_from is None
    assert challenged.action == "step_up" and challenged.downgraded_from == "lock"
    assert challenged.score == BANDS.lock_at - 1  # điểm hiển thị nằm trong vùng của hành động, không mâu thuẫn
    assert challenged.probability == pytest.approx(locked.probability)  # xác suất của bằng chứng không đổi


def test_a_correct_password_below_the_lock_band_is_left_as_it_is():
    result = combine_risk(ml_probability=0.6, hits=[], weights=weights({}), bands=BANDS, password_ok=True)
    assert result.action == "step_up" and result.score == 60 and result.downgraded_from is None


def test_a_rule_that_forces_a_lock_still_locks_even_with_the_correct_password():
    result = combine_risk(ml_probability=0.1, hits=[hit("forces_lock")], weights=weights({}), bands=BANDS, registry=CUSTOM, password_ok=True)
    assert result.action == "lock" and result.downgraded_from is None


def test_tor_is_strong_enough_to_lock_a_correct_password_when_the_score_reaches_lock():
    result = combine_risk(ml_probability=0.9, hits=[hit("tor_exit")], weights=weights({"tor_exit": 0.31}), bands=BANDS, password_ok=True)
    assert result.action == "lock" and result.downgraded_from is None


def test_a_shadow_strong_rule_does_not_keep_the_lock():
    result = combine_risk(ml_probability=0.9, hits=[hit("tor_exit", mode="shadow")], weights=weights({"tor_exit": 0.31}), bands=BANDS, password_ok=True)
    assert result.action == "step_up" and result.downgraded_from == "lock"


def test_the_real_rules_that_force_a_lock_are_the_strong_evidence():
    """Chỉ hai luật thật được ép khoá: đoán OTP liên tục và nguồn trong danh sách chặn."""
    assert sorted(rid for rid, s in REGISTRY.items() if s.min_action == "lock") == ["blocklist_hit", "otp_guessing"]


# ------------------------------------------------------------------------------------------------ mật khẩu sai: xác thực thêm -> khoá


def test_a_wrong_password_scored_at_step_up_is_locked_because_there_is_no_otp_to_ask():
    result = combine_risk(ml_probability=0.6, hits=[], weights=weights({}), bands=BANDS, password_ok=False)
    assert result.action == "lock" and result.upgraded_from == "step_up" and result.score == BANDS.lock_at


def test_without_the_password_flag_no_response_policy_is_applied():
    """Phép đo ngoại tuyến gọi không kèm cờ: giữ nguyên mức rủi ro thuần, không nâng, không hạ."""
    assert combine_risk(ml_probability=0.6, hits=[], weights=weights({}), bands=BANDS).action == "step_up"
    assert combine_risk(ml_probability=0.9, hits=[], weights=weights({}), bands=BANDS).action == "lock"


def test_a_wrong_password_below_step_up_or_already_locked_is_left_as_it_is():
    alert = combine_risk(ml_probability=0.3, hits=[], weights=weights({}), bands=BANDS, password_ok=False)
    locked = combine_risk(ml_probability=0.9, hits=[], weights=weights({}), bands=BANDS, password_ok=False)
    assert alert.action == "alert" and alert.upgraded_from is None
    assert locked.action == "lock" and locked.upgraded_from is None
