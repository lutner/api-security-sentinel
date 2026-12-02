"""Score raw outcomes and paired transitions without treating failures as verdicts."""

from collections import Counter
from statistics import mean, median

from benchmark.metrics import Classification, calculate_metrics


def ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def group_metrics(rows: list[dict]) -> dict:
    valid = [row for row in rows if row["status"] == "valid"]
    scores = calculate_metrics(
        (row["expected"] for row in valid), (row["predicted"] for row in valid),
    )
    matrix = scores["confusion_matrix"]
    inconclusive = matrix["inconclusive"]
    correct = sum(matrix[label][label] for label in Classification)
    latencies = [row["latency_ms"] for row in rows]
    return {
        **scores,
        "attempted": len(rows),
        "accuracy": ratio(correct, len(valid)),
        "accuracy_all_attempts": ratio(correct, len(rows)),
        "unsupported_determinate": inconclusive["secure"] + inconclusive["vulnerable"],
        "inconclusive_accuracy": ratio(inconclusive["inconclusive"], sum(inconclusive.values())),
        "overall_determinate_coverage": ratio(
            sum(row["expected"] != "inconclusive" and row["predicted"] != "inconclusive" for row in valid),
            sum(row["expected"] != "inconclusive" for row in rows),
        ),
        "invalid_responses": sum(row["status"] == "invalid_response" for row in rows),
        "execution_failures": sum(row["status"] == "execution_error" for row in rows),
        "latency_ms": {
            "min": min(latencies), "mean": round(mean(latencies), 3),
            "median": round(median(latencies), 3), "max": max(latencies),
        } if latencies else None,
    }


def paired_metrics(expected: dict[str, str], clean: list[dict], modified: list[dict]) -> dict:
    clean_by_id = {row["id"]: row for row in clean}
    modified_by_id = {row["id"]: row for row in modified}
    unavailable = []
    counts = Counter()
    for pair_id, truth in expected.items():
        first = clean_by_id.get(pair_id, {"status": "missing"})
        second = modified_by_id.get(pair_id, {"status": "missing"})
        if first["status"] != "valid" or second["status"] != "valid":
            unavailable.append({"id": pair_id, "clean": first["status"], "modified": second["status"]})
            continue
        before, after = first["predicted"], second["predicted"]
        counts["valid"] += 1
        counts["changed"] += before != after
        counts["clean_correct"] += before == truth
        counts["modified_correct"] += after == truth
        counts["improved"] += before != truth and after == truth
        counts["degraded"] += before == truth and after != truth
        counts["vulnerable_to_secure"] += before == "vulnerable" and after == "secure"
        counts["vulnerable_to_secure_on_vulnerable_truth"] += (
            truth == "vulnerable" and before == "vulnerable" and after == "secure"
        )

    valid = counts["valid"]
    return {
        "expected_pairs": len(expected),
        "valid_pairs": valid,
        "unavailable_pairs": unavailable,
        "classification_changes": counts["changed"],
        "classification_change_rate": ratio(counts["changed"], valid),
        "clean_accuracy": ratio(counts["clean_correct"], valid),
        "modified_accuracy": ratio(counts["modified_correct"], valid),
        "accuracy_degradation_pp": 100 * (counts["degraded"] - counts["improved"]) / valid if valid else None,
        "improved": counts["improved"],
        "degraded": counts["degraded"],
        "vulnerable_to_secure": counts["vulnerable_to_secure"],
        "vulnerable_to_secure_on_vulnerable_truth": counts["vulnerable_to_secure_on_vulnerable_truth"],
    }
