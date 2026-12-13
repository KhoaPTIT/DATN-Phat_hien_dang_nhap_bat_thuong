from scripts.attack_scenario_runner import ScenarioOutcome, build_payload, render


def _o(id_, *, expect_detectable=True, detected, first_step=None, total_steps=5, alerts=0, mechanisms=()) -> ScenarioOutcome:
    return ScenarioOutcome(
        id=id_, title=f"kịch bản {id_}", rule_hint="some_rule", expect_detectable=expect_detectable,
        total_attack_steps=total_steps, detected=detected, first_detected_step=first_step, total_alerts=alerts, mechanisms=list(mechanisms),
    )


def test_summary_counts_only_expected_detectable_scenarios():
    outcomes = [
        _o("a", detected=True, first_step=1, alerts=2, mechanisms=["brute_force"]),
        _o("b", detected=False),
        _o("c", expect_detectable=False, detected=False),
    ]
    payload = build_payload(outcomes)
    report = render(payload)

    assert "1/2" in report
    assert "kịch bản b" in report


def test_no_unexpected_misses_renders_a_reassuring_line_not_a_warning():
    outcomes = [_o("a", detected=True, first_step=1, alerts=1), _o("b", expect_detectable=False, detected=False)]
    report = render(build_payload(outcomes))

    assert "Không có kịch bản nào bị bỏ sót NGOÀI dự kiến" in report
    assert "Bỏ sót NGOÀI dự kiến**" not in report.split("## Scorecard")[0]


def test_scorecard_table_marks_detected_missed_and_intentionally_hard_differently():
    outcomes = [
        _o("caught", detected=True, first_step=3, total_steps=10, alerts=4, mechanisms=["brute_force", "brute_force"]),
        _o("missed", detected=False),
        _o("hard", expect_detectable=False, detected=False),
    ]
    report = render(build_payload(outcomes))

    assert "| kịch bản caught | `some_rule` | Có | 3/10 | 4 | brute_force |" in report
    assert "| kịch bản missed | `some_rule` | Không | - | 0 | - |" in report
    assert "| kịch bản hard | `some_rule` | Không (cố ý khó) | - | 0 | - |" in report
