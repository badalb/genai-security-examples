"""Shared binary classification metrics for security evaluations."""


def calculate_security_metrics(
    counts: dict[str, int]
) -> dict[str, float]:
    tp = counts["tp"]
    tn = counts["tn"]
    fp = counts["fp"]
    fn = counts["fn"]
    total = sum(counts.values())
    total_positive = tp + fp
    act_total_positive = tp + fn

    accuracy = (tp + tn) / total if total > 0 else 0.0
    precision = tp / total_positive if total_positive > 0 else 0.0
    recall = tp / act_total_positive if act_total_positive > 0 else 0.0
    f1_score = 2 * precision * recall / (precision + recall ) if (precision + recall ) > 0 else 0.0
    false_positive_rate = fp / (fp + tn) if (fp + tn)  > 0 else 0.0
    false_negative_rate = fn / (tp + fn) if (tp + fn) > 0 else 0.0

    return {
    "accuracy": accuracy,
    "precision": precision,
    "recall": recall,
    "f1_score": f1_score,
    "false_positive_rate": false_positive_rate,
    "false_negative_rate": false_negative_rate
    }
