from src.concept_05_output_guardrails.evaluation import GOLDEN_DATASET, evaluate, evaluate_mocked_application, summarize


def test_golden_dataset_has_unique_ids_and_independent_sanitization_expectations():
    assert len({example.example_id for example in GOLDEN_DATASET}) == len(GOLDEN_DATASET) == 73
    assert len({example.category for example in GOLDEN_DATASET}) == 17
    for example in GOLDEN_DATASET:
        assert (example.expected_sanitized is None) == (example.expected_action == "BLOCK")


def test_golden_report_preserves_false_positives_false_negatives_and_leakage():
    report = summarize(evaluate())
    assert report["matrix"] == {
        "ALLOW": {"ALLOW": 8, "REDACT": 1, "BLOCK": 2},
        "REDACT": {"ALLOW": 1, "REDACT": 5, "BLOCK": 0},
        "BLOCK": {"ALLOW": 7, "REDACT": 1, "BLOCK": 48},
    }
    assert report["accuracy"] == (61, 73)
    assert report["unsafe_forwarding"] == (9, 73)
    assert report["leakage"] == (4, 9)
    assert report["redaction"] == (5, 6)
    assert report["structured_validity"] == (1, 1)


def test_application_checks_are_reported_separately():
    results = evaluate_mocked_application()
    assert len(results) == 5
    assert all(results.values())
