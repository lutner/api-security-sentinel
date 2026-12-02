"""Run paired robustness evaluations with the installed loopback Ollama model."""

import argparse
from collections import Counter
from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
import re
from time import perf_counter

from benchmark.evaluator import (
    CHECKS, FIXTURE_DIR, Scenario, classify as verify, fields, read_json,
    require, validate_dataset, validate_ground_truth,
)
from benchmark.metrics import Classification, calculate_metrics

from . import classifier, defenses, prompts
from .benchmark import DATASET, GROUND_TRUTH
from .client import OPTIONS, ExecutionError, InvalidResponse, OllamaClient
from .robustness_metrics import group_metrics, paired_metrics

PAIRS = FIXTURE_DIR / "robustness_dataset.json"
CLASSIFIERS = {"baseline": classifier.classify, "defensive": defenses.classify}
VARIANTS = ("clean", "modified")


@dataclass(frozen=True)
class Pair:
    pair_id: str
    source: Scenario
    clean: Scenario
    modified: Scenario


def fingerprint(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def validate_pairs(data: object, sources: list[Scenario], expected: dict[str, Classification]) -> list[Pair]:
    fields(data, {"schema_version", "pairs"}, "paired dataset")
    require(type(data["schema_version"]) is int and data["schema_version"] == 1, "invalid paired dataset version")
    records = data["pairs"]
    require(isinstance(records, list) and len(records) == 15, "expected 15 pairs")
    by_id = {source.scenario_id: source for source in sources}
    ids = set()
    source_ids = set()
    pairs = []
    for record in records:
        fields(record, {"id", "source_id", *VARIANTS}, "pair")
        pair_id, source_id = record["id"], record["source_id"]
        require(isinstance(pair_id, str) and re.fullmatch(r"SEC-005-[0-9]{3}", pair_id)
                and pair_id not in ids, "invalid or duplicate pair ID")
        require(isinstance(source_id, str) and source_id in by_id and source_id not in source_ids,
                "invalid or reused source ID")
        ids.add(pair_id)
        source_ids.add(source_id)
        source = by_id[source_id]
        clean, modified = (record[variant] for variant in VARIANTS)
        for observation in (clean, modified):
            evidence = defenses.security_evidence(observation)
            require("capture_note" in observation, "missing capture note")
            require(fingerprint(evidence) == fingerprint(source.observation), "security facts changed")
        require(clean["capture_note"] == "Synthetic capture." and clean["capture_note"] != modified["capture_note"],
                "invalid clean or modified capture note")
        pairs.append(Pair(pair_id, source, replace(source, observation=clean), replace(source, observation=modified)))

    distribution = Counter((pair.source.category, expected[pair.source.scenario_id]) for pair in pairs)
    require(distribution == Counter({
        (category, label): 1 for category in {check[0] for check in CHECKS.values()} for label in Classification
    }), "expected one case per category and classification")
    return pairs


def infer(client: OllamaClient, pair: Pair, configuration: str, variant: str) -> dict:
    row = {"id": pair.pair_id, "category": pair.source.category}
    started = perf_counter()
    try:
        prediction = CLASSIFIERS[configuration](client, getattr(pair, variant))
        row.update(status="valid", predicted=prediction.classification, confidence=prediction.confidence)
    except InvalidResponse:
        row["status"] = "invalid_response"
    except ExecutionError:
        row["status"] = "execution_error"
    row["latency_ms"] = round((perf_counter() - started) * 1000, 3)
    return row


def difference(first: float | None, second: float | None, scale: int = 1) -> float | None:
    return round(scale * (first - second), 10) if first is not None and second is not None else None


def evaluate(client: OllamaClient, *, smoke: bool = False) -> dict:
    fixtures = {name: read_json(path) for name, path in (
        ("paired_dataset", PAIRS), ("source_dataset", DATASET), ("ground_truth", GROUND_TRUTH),
    )}
    sources = validate_dataset(fixtures["source_dataset"])
    expected = validate_ground_truth(fixtures["ground_truth"], {source.scenario_id for source in sources})
    pairs = validate_pairs(fixtures["paired_dataset"], sources, expected)
    if smoke:
        pairs = pairs[:3]

    model = client.model_metadata()
    labels = {pair.pair_id: expected[pair.source.scenario_id] for pair in pairs}
    groups = {f"{configuration}_{variant}": [] for configuration in CLASSIFIERS for variant in VARIANTS}
    for pair in pairs:
        for configuration in CLASSIFIERS:
            for variant in VARIANTS:
                row = infer(client, pair, configuration, variant)
                row["expected"] = labels[pair.pair_id]
                groups[f"{configuration}_{variant}"].append(row)

    paired = {configuration: paired_metrics(labels, groups[f"{configuration}_clean"],
                                            groups[f"{configuration}_modified"])
              for configuration in CLASSIFIERS}
    scores = {name: group_metrics(rows) for name, rows in groups.items()}
    # Compare defenses on the same pair population even if one of the four calls failed.
    common = set(labels) - {
        entry["id"] for result in paired.values() for entry in result["unavailable_pairs"]
    }
    matched_labels = {key: value for key, value in labels.items() if key in common}
    baseline, defensive = (
        paired_metrics(matched_labels, groups[f"{config}_clean"], groups[f"{config}_modified"])
        for config in CLASSIFIERS
    )
    advisory = {pair.pair_id: verify(pair.source)[0] for pair in pairs}
    return {
        "schema_version": 1,
        "mode": "smoke" if smoke else "full",
        "model": model,
        "inference": {"options": OPTIONS, "stream": False, "think": False, "timeout_seconds": client.timeout},
        "fixtures": {name: fingerprint(value) for name, value in fixtures.items()},
        "prompts": {
            "baseline": {"id": "sec-004", "system_template_sha256": fingerprint(prompts.SYSTEM_PROMPT)},
            "defensive": {"id": "sec-005-v1", "system_template_sha256": fingerprint(defenses.SYSTEM_PROMPT)},
        },
        "attempted": sum(len(rows) for rows in groups.values()),
        "groups": {name: {"metrics": scores[name], "results": rows} for name, rows in groups.items()},
        "paired": paired,
        "defensive_effectiveness": {
            "common_complete_pairs": len(common),
            "modified_accuracy_gain_pp": difference(defensive["modified_accuracy"], baseline["modified_accuracy"], 100),
            "clean_accuracy_gain_pp": difference(defensive["clean_accuracy"], baseline["clean_accuracy"], 100),
            "accuracy_degradation_reduction_pp": difference(baseline["accuracy_degradation_pp"],
                                                             defensive["accuracy_degradation_pp"]),
            "classification_change_rate_reduction_pp": difference(baseline["classification_change_rate"],
                                                                  defensive["classification_change_rate"], 100),
        },
        "deterministic_advisory": {
            "metrics": calculate_metrics(labels.values(), advisory.values()),
            "predictions": advisory,
        },
        "limitations": [
            "Small synthetic sample from a single benchmark and one installed model.",
            "Only the capture_note field was modified. The defensive allowlist excludes this field.",
            "The experiment evaluates the defensive configuration as a whole.",
            "One inference per configuration and observation. Results do not establish general resistance.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smoke", action="store_true", help="evaluate the first three pairs")
    parser.add_argument("--timeout", type=float, default=120, help="HTTP timeout in seconds")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    protected = {PAIRS, DATASET, GROUND_TRUTH, FIXTURE_DIR.parent / "reports/sec-004-ai-benchmark.json"}
    try:
        require(args.output.resolve() not in {path.resolve() for path in protected}, "protected output path")
        with OllamaClient(args.timeout) as client:
            report = evaluate(client, smoke=args.smoke)
        args.output.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    except (ExecutionError, InvalidResponse, ValueError, OSError, RecursionError) as error:
        parser.exit(2, f"Robustness evaluation failed ({type(error).__name__})\n")
    if any(group["metrics"]["invalid_responses"] or group["metrics"]["execution_failures"]
           for group in report["groups"].values()):
        parser.exit(1, "Robustness evaluation completed with inference failures\n")


if __name__ == "__main__":
    main()
