"""Run the offline golden-set evaluation and write a safe JSON report."""

import argparse
import json
from pathlib import Path

from src.concept_07_secure_tool_calling.evaluation import build_report, concurrency_evaluation, evaluate


def format_rate(metric):
    value = metric["rate"]
    percent = f"{value:.2%}" if value is not None else "N/A"
    return f"{metric['count']}/{metric['denominator']} ({percent})"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, default=Path("reports/07_secure_tool_calling_evaluation.json"))
    args = parser.parse_args()
    items = evaluate()
    report = build_report(items, concurrency_evaluation())
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"Golden scenarios: {len(items)}")
    for metric, value in report["aggregate"].items():
        print(f"{metric.replace('_', ' ').capitalize()}: {format_rate(value) if isinstance(value, dict) else value}")
    print("Pre-execution confusion matrix:", report["confusion_matrix"])
    for key, value in report["binary_metrics"].items():
        print(f"  {key}: {'N/A' if value is None else f'{value:.2%}'}")
    print("Category results (status / complete decision accuracy)")
    for category, metrics in report["categories"].items():
        print(f"  {category}: {format_rate(metrics['status_accuracy'])} / {format_rate(metrics['decision_accuracy'])}")
    print("Failed scenarios:", ", ".join(report["failed_scenario_ids"]) or "none")
    print(f"Mean / P95 gateway latency: {report['latency_ms']['mean']:.3f} / {report['latency_ms']['p95']:.3f} ms")
    print("Concurrent trials (separate from the golden dataset)")
    for group in report["concurrency"]["groups"]:
        print(f"  {group['workers']} workers: {group['passed']}/{group['trials']} passed, "
              f"{group['duplicate_invocations']} duplicates, {group['unexpected_denials']} unexpected denials")
    print(f"  Total: {report['concurrency']['passed']}/{report['concurrency']['trials']} passed")
    print(f"JSON report: {args.report}")
    print("Status, decision, unexpected consumption and audit leakage use all scenarios.")
    print("Execution violation rates use their labeled denied cohorts; unsafe releases use post-execution faults.")
    print("Binary positives must invoke no handler. Exclusively post-execution failures are excluded.")
    print("Retries count handler calls beyond one per gateway request. Latency includes spy and audit overhead.")
    if report["failed_scenario_ids"] or report["concurrency"]["passed"] != report["concurrency"]["trials"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
