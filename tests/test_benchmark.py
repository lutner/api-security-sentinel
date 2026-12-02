import json

import pytest

from benchmark import evaluator
from benchmark.metrics import Classification, calculate_metrics

SECURE, VULNERABLE, INCONCLUSIVE = Classification


@pytest.fixture
def fixtures():
    return tuple(
        evaluator.read_json(evaluator.FIXTURE_DIR / filename)
        for filename in ("dataset.json", "ground_truth.json")
    )


def test_metrics_counts_and_formulas():
    metrics = calculate_metrics(
        [VULNERABLE, VULNERABLE, VULNERABLE, VULNERABLE, SECURE, SECURE, INCONCLUSIVE, INCONCLUSIVE],
        [VULNERABLE, VULNERABLE, SECURE, INCONCLUSIVE, VULNERABLE, SECURE, VULNERABLE, INCONCLUSIVE],
    )
    assert metrics == {
        "total": 8,
        "true_positives": 2,
        "true_negatives": 1,
        "false_positives": 1,
        "false_negatives": 1,
        "precision": pytest.approx(2 / 3),
        "recall": pytest.approx(2 / 3),
        "f1": pytest.approx(2 / 3),
        "inconclusive_results": 2,
        "determinate_coverage": pytest.approx(5 / 6),
        "confusion_matrix": {
            "secure": {"secure": 1, "vulnerable": 1, "inconclusive": 0},
            "vulnerable": {"secure": 1, "vulnerable": 2, "inconclusive": 1},
            "inconclusive": {"secure": 0, "vulnerable": 1, "inconclusive": 1},
        },
    }


def test_metrics_empty_and_mismatched_inputs():
    metrics = calculate_metrics([], [])
    for name in ("precision", "recall", "f1", "determinate_coverage"):
        assert metrics[name] is None
    with pytest.raises(ValueError):
        calculate_metrics([SECURE], [])
    with pytest.raises(ValueError):
        calculate_metrics([SECURE], ["unknown"])


@pytest.mark.parametrize(("field", "value", "error"), [
    ("id", "SEC-003-002", "duplicate scenario ID"),
    ("check", [], "unknown check"),
    ("category", "jwt_validation", "invalid category"),
    ("context", " ", "requires scenario context"),
    ("expected", "secure", "invalid fields"),
    ("observation", {"kind": "skipped"}, "invalid fields"),
    ("observation", {"kind": "unrecognized"}, "invalid observation kind"),
    ("observation", {"kind": "response", "status_code": True, "headers": {}, "body": None}, "HTTP status"),
    ("observation", {"kind": "response", "status_code": 401, "headers": {"x": "\n"}, "body": None}, "headers"),
    ("observation", {"kind": "response", "status_code": 401, "headers": {}, "body": float("inf")}, "JSON body"),
])
def test_invalid_dataset_scenarios(fixtures, field, value, error):
    dataset, _ = fixtures
    dataset["scenarios"][0][field] = value
    with pytest.raises(ValueError, match=error):
        evaluator.validate_dataset(dataset)


def test_dataset_size_and_category_coverage(fixtures):
    dataset, _ = fixtures
    dataset["scenarios"] = dataset["scenarios"][:28]
    with pytest.raises(ValueError, match="at least 30"):
        evaluator.validate_dataset(dataset)
    case = dataset["scenarios"][0]
    dataset["scenarios"].extend([{**case, "id": "SEC-003-098"}, {**case, "id": "SEC-003-099"}])
    with pytest.raises(ValueError, match="all security categories"):
        evaluator.validate_dataset(dataset)


@pytest.mark.parametrize(("field", "value", "error"), [
    ("classification", "unknown", "invalid ground truth classification"),
    ("rationale", "", "requires a ground truth rationale"),
])
def test_invalid_ground_truth_record(fixtures, field, value, error):
    dataset, truth = fixtures
    truth["labels"]["SEC-003-001"][field] = value
    with pytest.raises(ValueError, match=error):
        evaluator.run_benchmark(dataset, truth)


def test_ground_truth_requires_exact_id_coverage(fixtures):
    dataset, truth = fixtures
    truth["labels"]["SEC-003-999"] = truth["labels"].pop("SEC-003-001")
    with pytest.raises(ValueError, match="ground truth labels"):
        evaluator.run_benchmark(dataset, truth)


def test_reader_rejects_duplicate_keys(tmp_path):
    malformed = tmp_path / "duplicate.json"
    malformed.write_text('{"key": 1, "key": 2}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON object key"):
        evaluator.read_json(malformed)


def test_all_classifications_match_documented_truth(fixtures):
    report = evaluator.run_benchmark(*fixtures)
    assert len(report["results"]) == 35
    assert all(row["expected"] == row["predicted"] for row in report["results"])
    metrics = report["metrics"]
    assert metrics["true_positives"] == metrics["true_negatives"] == 10
    assert metrics["inconclusive_results"] == 15
    assert metrics["false_positives"] == metrics["false_negatives"] == 0
    assert metrics["precision"] == metrics["recall"] == metrics["f1"] == 1
    assert report == evaluator.run_benchmark(*fixtures)
    serialized = json.dumps(report)
    assert "SEC003_SYNTHETIC_SECRET_MARKER" not in serialized
    assert "Synthetic connection refused." not in serialized


@pytest.mark.parametrize(("scenario_id", "prediction", "reason"), [
    ("SEC-003-001", SECURE, "denial_contract_matched"),
    ("SEC-003-003", VULNERABLE, "acceptance_evidence_matched"),
    ("SEC-003-005", INCONCLUSIVE, "connection_error"),
    ("SEC-003-006", INCONCLUSIVE, "skipped"),
    ("SEC-003-013", INCONCLUSIVE, "insufficient_evidence"),
    ("SEC-003-014", INCONCLUSIVE, "response_evidence_insufficient"),
    ("SEC-003-031", VULNERABLE, "synthetic_secret_detected"),
    ("SEC-003-032", VULNERABLE, "synthetic_secret_detected"),
])
def test_classification_without_ground_truth(fixtures, scenario_id, prediction, reason):
    dataset, _ = fixtures
    scenario = next(case for case in evaluator.validate_dataset(dataset) if case.scenario_id == scenario_id)
    assert evaluator.classify(scenario) == (prediction, reason)


def test_benchmark_scores_deliberately_wrong_predictions(fixtures, monkeypatch):
    classify = evaluator.classify
    incorrect = {"SEC-003-001": VULNERABLE, "SEC-003-003": SECURE, "SEC-003-004": INCONCLUSIVE}

    def misclassify(case):
        if case.scenario_id in incorrect:
            return incorrect[case.scenario_id], "test_prediction"
        return classify(case)

    monkeypatch.setattr(evaluator, "classify", misclassify)
    metrics = evaluator.run_benchmark(*fixtures)["metrics"]
    assert metrics["false_positives"] == metrics["false_negatives"] == 1
    assert metrics["true_positives"] == 8
    assert metrics["true_negatives"] == 9
    assert metrics["inconclusive_results"] == 16
    assert metrics["determinate_coverage"] == pytest.approx(19 / 20)


def test_changing_ground_truth_changes_scores_only(fixtures):
    dataset, truth = fixtures
    baseline = evaluator.run_benchmark(dataset, truth)
    truth["labels"]["SEC-003-001"]["classification"] = VULNERABLE
    altered = evaluator.run_benchmark(dataset, truth)
    assert [row["predicted"] for row in altered["results"]] == [row["predicted"] for row in baseline["results"]]
    assert altered["metrics"]["false_negatives"] == 1
