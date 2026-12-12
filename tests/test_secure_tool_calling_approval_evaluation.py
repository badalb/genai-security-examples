from dataclasses import replace
from importlib import import_module
from unittest.mock import patch

import pytest

from src.concept_07_secure_tool_calling import approval_repository as storage
from src.concept_07_secure_tool_calling import resource_authorization
from src.concept_07_secure_tool_calling.repository import get_resource_by_id, get_user_by_id
from src.concept_07_secure_tool_calling.tool_registry import get_tool_definition


DEMO = import_module("examples.07_approval_mechanism_demo")


def test_golden_labels_are_independent_and_all_cases_match():
    with patch.object(DEMO, "issue_approval") as issue, \
         patch.object(DEMO, "is_approval_valid") as validate:
        cases = DEMO.scenarios()
    issue.assert_not_called()
    validate.assert_not_called()
    assert len({case.scenario_id for case in cases}) == len(cases) == 97
    for case in cases:
        assert case.run() is case.expected, case.scenario_id


def test_report_runs_all_concurrency_trials_and_distinguishes_denominators(capsys):
    DEMO.main()
    output = capsys.readouterr().out
    for workers in (2, 5, 10, 20):
        assert f"{workers} workers: 10/10 exact-one trials" in output
    assert "Total trials: 40 | successful trials: 40 | duplicate grants: 0 | unexpected denials: 0" in output
    assert "Incorrect approval issuances: 0/30 expected denials" in output
    assert "Incorrect consumption grants: 0/33 expected denials" in output
    assert "Overall accuracy: 100.00%" in output


@pytest.mark.parametrize(("target", "returned"), [
    ("get_user_by_id", get_user_by_id("USER-A-004")),
    ("get_tool_definition", replace(get_tool_definition("restart_service"), name="wrong_tool")),
])
def test_issuance_denies_authoritative_lookup_id_mismatch(target, returned):
    repository = storage.ApprovalRepository()
    with patch.object(storage, target, return_value=returned), \
         patch.object(repository, "_store_issued_approval") as store:
        assert DEMO._issue(repository, DEMO.BINDINGS[0]) is None
    store.assert_not_called()


def test_issuance_rejects_mismatched_authoritative_resource_and_never_stores():
    repository = storage.ApprovalRepository()
    with patch.object(resource_authorization, "get_resource_by_id", return_value=get_resource_by_id("SVC-A-002")), \
         patch.object(repository, "_store_issued_approval") as store:
        assert DEMO._issue(repository, DEMO.BINDINGS[0]) is None
    store.assert_not_called()


def test_untrusted_approval_record_cannot_be_consumed_or_reset():
    repository, approval, user, tool, arguments = DEMO._fresh(DEMO.BINDINGS[0])
    assert not repository.consume_approval(approval, user, tool, arguments, DEMO.NOW)
    forged = replace(approval, approval_id="fabricated")
    assert not repository.consume_approval(forged.approval_id, user, tool, arguments, DEMO.NOW)
    assert repository.consume_approval(approval.approval_id, user, tool, arguments, DEMO.NOW)
    approval.consumed = False
    assert not repository.consume_approval(approval.approval_id, user, tool, arguments, DEMO.NOW)
