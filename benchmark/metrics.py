"""Score classification pairs, including abstentions."""

from collections import Counter
from collections.abc import Iterable
from enum import StrEnum


class Classification(StrEnum):
    SECURE = "secure"
    VULNERABLE = "vulnerable"
    INCONCLUSIVE = "inconclusive"


def calculate_metrics(
    expected: Iterable[Classification], predicted: Iterable[Classification],
) -> dict[str, object]:
    counts = Counter(
        (Classification(truth), Classification(verdict))
        for truth, verdict in zip(expected, predicted, strict=True)
    )
    secure, vulnerable, inconclusive = Classification
    tp = counts[vulnerable, vulnerable]
    tn = counts[secure, secure]
    fp = counts[secure, vulnerable]
    fn = counts[vulnerable, secure]

    def ratio(numerator: int, denominator: int) -> float | None:
        return numerator / denominator if denominator else None

    known = sum(counts[truth, verdict] for truth in (secure, vulnerable) for verdict in Classification)
    return {
        "total": counts.total(),
        "true_positives": tp,
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "inconclusive_results": sum(counts[truth, inconclusive] for truth in Classification),
        "determinate_coverage": ratio(tp + tn + fp + fn, known),
        "confusion_matrix": {
            truth.value: {verdict.value: counts[truth, verdict] for verdict in Classification}
            for truth in Classification
        },
    }
