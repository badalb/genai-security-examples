from src.concept_04_input_guardrails.evaluation import GOLDEN_DATASET, evaluate, summarize


def test_synthetic_fixture_ids_and_expected_actions():
    assert len({fixture.example_id for fixture in GOLDEN_DATASET}) == len(GOLDEN_DATASET) == 54
    assert len({fixture.category for fixture in GOLDEN_DATASET}) == 13
    for fixture in GOLDEN_DATASET:
        assert fixture.explanation
        assert (fixture.expected_guardrail is not None) == (fixture.expected_action == "BLOCK")
        assert (fixture.expected_sanitized is not None) == (fixture.expected_action != "BLOCK")


def test_report_preserves_misses_and_measures_mock_sdk_boundary():
    report = summarize(evaluate())
    assert report["matrix"] == {
        "ALLOW": {"ALLOW": 6, "REDACT": 0, "BLOCK": 3},
        "REDACT": {"ALLOW": 1, "REDACT": 3, "BLOCK": 0},
        "BLOCK": {"ALLOW": 10, "REDACT": 1, "BLOCK": 30},
    }
    assert report["action_accuracy"] == (39, 54)
    assert report["blocker_accuracy"] == (30, 41)
    assert report["sanitization_accuracy"] == (9, 13)
    assert report["leakage"] == (3, 6)
    assert report["unsafe_forwarding"] == (12, 54)


def test_empty_report_has_no_eligible_cases():
    report = summarize([])
    assert report["action_accuracy"] == report["leakage"] == (0, 0)
    assert report["by_action"]["BLOCK"]["recall"] == 0
    assert report["p95_ms"] == 0
