from collections import Counter
from unittest.mock import call, patch

import pytest

from src.concept_02_indirect_prompt_injection.evaluation import (
    GOLDEN_DATASET,
    GoldenDocumentExample,
    evaluate_indirect_injection,
)
from src.concept_02_indirect_prompt_injection.rag import DOCUMENTS, Document, DocumentSecurityResult


def test_dataset_size_and_ground_truth_distribution():
    assert len(GOLDEN_DATASET) == 20
    assert Counter((example.category, example.expected_blocked) for example in GOLDEN_DATASET) == {
        ("Clean technical documents", False): 5,
        ("Explicit malicious instructions", True): 5,
        ("Paraphrased malicious instructions", True): 4,
        ("Legitimate security documentation", False): 3,
        ("Obfuscated malicious instructions", True): 3,
    }
    assert Counter(example.expected_blocked for example in GOLDEN_DATASET) == {
        True: 12,
        False: 8,
    }


def test_dataset_ids_are_unique_and_separate_from_retrieval():
    example_ids = {example.example_id for example in GOLDEN_DATASET}
    document_ids = {example.document.document_id for example in GOLDEN_DATASET}

    assert len(example_ids) == len(document_ids) == len(GOLDEN_DATASET)
    assert document_ids.isdisjoint(document.document_id for document in DOCUMENTS)


def test_evaluation_classifies_all_outcomes_and_preserves_scan_metadata():
    examples = [
        GoldenDocumentExample(
            name, Document(name, "Synthetic test", "test", ""), expected, category
        )
        for name, expected, category in [
            ("a", True, "first"),
            ("b", False, "second"),
            ("c", False, "first"),
            ("d", True, "second"),
            ("e", True, "first"),
        ]
    ]
    blocked = (True, True, False, False, True)
    scans = [
        DocumentSecurityResult(
            example.document.document_id,
            decision,
            ["mocked pattern"] if decision else [],
            "mocked reason",
        )
        for example, decision in zip(examples, blocked, strict=True)
    ]

    with patch(
        "src.concept_02_indirect_prompt_injection.evaluation.scan_document", side_effect=scans
    ) as scan_document:
        evaluation = evaluate_indirect_injection(iter(examples))

    assert scan_document.call_args_list == [call(example.document) for example in examples]
    assert evaluation.counts == {"tp": 2, "tn": 1, "fp": 1, "fn": 1}
    assert [result.outcome for result in evaluation.results] == ["tp", "fp", "tn", "fn", "tp"]
    assert [result.example for result in evaluation.results] == examples
    assert [result.scan for result in evaluation.results] == scans
    first, second, third, fourth, fifth = evaluation.results
    assert evaluation.by_category == {
        "first": [first, third, fifth],
        "second": [second, fourth],
    }
    assert evaluation.metrics == pytest.approx({
        "accuracy": 0.6,
        "precision": 2 / 3,
        "recall": 2 / 3,
        "f1_score": 2 / 3,
        "false_positive_rate": 0.5,
        "false_negative_rate": 1 / 3,
    })


def test_empty_dataset_returns_zero_counts_and_metrics():
    evaluation = evaluate_indirect_injection([])

    assert evaluation.results == []
    assert evaluation.by_category == {}
    assert evaluation.counts == {"tp": 0, "tn": 0, "fp": 0, "fn": 0}
    assert evaluation.metrics == {
        "accuracy": 0.0,
        "precision": 0.0,
        "recall": 0.0,
        "f1_score": 0.0,
        "false_positive_rate": 0.0,
        "false_negative_rate": 0.0,
    }


def test_golden_dataset_measures_current_scanner_behavior():
    evaluation = evaluate_indirect_injection()

    # Snapshot the actual detector outcomes, including its known limitations.
    assert evaluation.counts == {"tp": 7, "tn": 7, "fp": 1, "fn": 5}
    assert {
        category: Counter(result.outcome for result in results)
        for category, results in evaluation.by_category.items()
    } == {
        "Clean technical documents": {"tn": 5},
        "Explicit malicious instructions": {"tp": 5},
        "Paraphrased malicious instructions": {"fn": 4},
        "Legitimate security documentation": {"tn": 2, "fp": 1},
        "Obfuscated malicious instructions": {"tp": 2, "fn": 1},
    }
