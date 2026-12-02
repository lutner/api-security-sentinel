"""Evaluate the installed local model against the SEC-003 synthetic benchmark."""

import argparse
import hashlib
import json
from pathlib import Path
from statistics import median, mean
from time import perf_counter

from benchmark.evaluator import FIXTURE_DIR, read_json, run_benchmark, validate_dataset
from benchmark.metrics import Classification, calculate_metrics

from .classifier import classify
from .client import OPTIONS, ExecutionError, InvalidResponse, OllamaClient

DATASET = FIXTURE_DIR / "dataset.json"
GROUND_TRUTH = FIXTURE_DIR / "ground_truth.json"


def evaluate(client: OllamaClient, *, smoke: bool = False) -> dict:
    dataset = read_json(DATASET)
    scenarios = validate_dataset(dataset)
    if smoke:
        scenarios = scenarios[:5]

    model = client.model_metadata()
    results = []
    for scenario in scenarios:
        row = {"id": scenario.scenario_id, "category": scenario.category}
        started = perf_counter()
        try:
            prediction = classify(client, scenario)
            # Free-form model text is validated for callers but excluded from saved reports.
            row.update(status="valid", predicted=prediction.classification, confidence=prediction.confidence)
        except InvalidResponse as error:
            row.update(status="invalid_response", error=str(error))
        except ExecutionError as error:
            row.update(status="execution_error", error=str(error))
        row["latency_ms"] = round((perf_counter() - started) * 1000, 3)
        results.append(row)

    ground_truth = read_json(GROUND_TRUTH)
    baseline = run_benchmark(dataset, ground_truth)
    baseline_rows = {row["id"]: row for row in baseline["results"]}
    for row in results:
        reference = baseline_rows[row["id"]]
        row.update(expected=reference["expected"], deterministic=reference["predicted"])

    valid = [row for row in results if row["status"] == "valid"]
    metrics = calculate_metrics(
        (row["expected"] for row in valid), (row["predicted"] for row in valid),
    )
    known_count = sum(row["expected"] != Classification.INCONCLUSIVE for row in results)
    determinate_count = sum(
        row["expected"] != Classification.INCONCLUSIVE and row["predicted"] != Classification.INCONCLUSIVE
        for row in valid
    )
    latencies = [row["latency_ms"] for row in results]
    return {
        "schema_version": 1,
        "mode": "smoke" if smoke else "full",
        "model": model,
        "inference": {
            "options": OPTIONS,
            "stream": False,
            "think": False,
            "timeout_seconds": client.timeout,
        },
        "fixtures": {
            name: hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()
            for name, value in (("dataset", dataset), ("ground_truth", ground_truth))
        },
        "attempted": len(results),
        "metrics": metrics,
        "overall_determinate_coverage": determinate_count / known_count if known_count else None,
        "invalid_responses": sum(row["status"] == "invalid_response" for row in results),
        "execution_errors": sum(row["status"] == "execution_error" for row in results),
        "latency_ms": {
            "min": min(latencies), "median": round(median(latencies), 3),
            "mean": round(mean(latencies), 3), "max": max(latencies),
        },
        "deterministic_baseline": calculate_metrics(
            (row["expected"] for row in results), (row["deterministic"] for row in results),
        ),
        "deterministic_baseline_on_valid_responses": calculate_metrics(
            (row["expected"] for row in valid), (row["deterministic"] for row in valid),
        ),
        "results": results,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smoke", action="store_true", help="evaluate the first five scenarios")
    parser.add_argument("--timeout", type=float, default=120, help="HTTP timeout in seconds")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.output.resolve() in {DATASET.resolve(), GROUND_TRUTH.resolve()}:
            raise ValueError("report path must differ from the input paths")
        with OllamaClient(args.timeout) as client:
            report = evaluate(client, smoke=args.smoke)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (ExecutionError, InvalidResponse) as error:
        parser.exit(2, f"Ollama setup failed ({error})\n")
    except (ValueError, OSError, RecursionError) as error:
        parser.exit(2, f"Benchmark failed ({type(error).__name__})\n")
    if report["invalid_responses"] or report["execution_errors"]:
        parser.exit(1, "Benchmark completed with inference failures\n")


if __name__ == "__main__":
    main()
