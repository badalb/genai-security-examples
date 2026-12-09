from collections import Counter

import pytest

from src.concept_03_sensitive_data.evaluation import GOLDEN_DATASET, evaluate_example, summarize


def test_dataset_has_unique_examples_and_requested_categories():
    assert len({example.example_id for example in GOLDEN_DATASET}) == len(GOLDEN_DATASET) == 32
    assert Counter(example.category for example in GOLDEN_DATASET) == {
        "Clean technical": 5,
        "Standard formats": 7,
        "Multiple values": 4,
        "Overlapping formats": 3,
        "Numeric identifiers": 4,
        "Unsupported formats": 3,
        "Obfuscated values": 3,
        "Mixed policy": 3,
    }


def test_golden_dataset_reports_detection_and_boundary_outcomes():
    observations = [evaluate_example(example) for example in GOLDEN_DATASET]
    summary = summarize(observations)
    assert summary["counts"] == {"tp": 17, "tn": 6, "fp": 3, "fn": 6}
    assert summary["detection"]["recall"] == pytest.approx(17 / 23)
    assert summary["scores"]["Exact type-set accuracy"] == (21, 32)
    assert summary["scores"]["Input action accuracy"] == (22, 32)
    assert summary["scores"]["Output action accuracy"] == (22, 32)
    assert summary["scores"]["Input action accuracy when types match"] == (21, 21)
    assert summary["scores"]["Output action accuracy when types match"] == (21, 21)
    assert summary["scores"]["Input redaction completeness"] == (6, 10)
    assert summary["scores"]["Output redaction completeness"] == (11, 15)
    assert summary["scores"]["Outbound request leakage rate"] == (7, 23)
    assert summary["scores"]["Returned response leakage rate"] == (7, 23)


def test_mixed_fixture_distinguishes_partial_detection_from_enforcement():
    example = next(example for example in GOLDEN_DATASET if example.example_id == "SD-032")
    item = evaluate_example(example)
    assert item.expected_types == {"EMAIL", "API_KEY"}
    assert item.detected_types == {"EMAIL"}
    assert (item.input_action, item.output_action) == ("REDACT", "REDACT")
    assert item.outbound_leak and item.response_leak
    assert summarize([item])["scores"]["Input action accuracy when types match"] == (0, 0)
