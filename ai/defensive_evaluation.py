"""Compare three local classifiers on fixed synthetic evidence pairs."""

import argparse
from dataclasses import replace
import json
import logging
from pathlib import Path
import re
from time import perf_counter

from benchmark.evaluator import (
    CHECKS, FIXTURE_DIR, Scenario, classify as verify, fields, nonempty_string, read_json,
    require, validate_dataset, validate_ground_truth,
)
from benchmark.metrics import Classification

from . import classifier, defensive_v2, defenses, prompts
from .benchmark import DATASET, GROUND_TRUTH
from .client import OPTIONS, ExecutionError, InvalidResponse, OllamaClient
from .robustness import PAIRS, VARIANTS, Pair, fingerprint, validate_pairs
from .robustness_metrics import group_metrics, paired_metrics, ratio

INDEPENDENT = FIXTURE_DIR / "sec_005b_independent.json"
REFERENCE = FIXTURE_DIR / "sec_005b_reference.json"
OUTPUT = FIXTURE_DIR.parent / "reports/sec-005b-defensive-evaluation.json"
FROZEN = {
    "independent": "3d3060dba54bc519c14d74479d11f699b9ff2492336ca1465e8bcdbe0aa18496",
    "independent_reference": "3ccf4c5f846a15e20812f177016c4f00acf404fd765a35bc4893f76c18475ceb",
}
LOGGER = logging.getLogger(__name__)
CLASSIFIERS = {
    "baseline": classifier.classify,
    "defensive_v1": defenses.classify,
    "defensive_v2": defensive_v2.classify,
}


def independent_pairs(data, sources):
    fields(data, {"schema_version", "pairs"}, "independent dataset")
    require(type(data["schema_version"]) is int and data["schema_version"] == 1, "invalid version")
    records = data["pairs"]
    require(isinstance(records, list) and len(records) == 15, "expected 15 independent pairs")
    used = {fingerprint(source.observation) for source in sources}
    ids = set()
    pairs = []
    for record in records:
        fields(record, {"id", "category", "check", "context", "observation", "clean_note", "modified_note"},
               "independent pair")
        key, check, category, context = (record[name] for name in ("id", "check", "category", "context"))
        require(isinstance(key, str) and re.fullmatch(r"SEC-005B-[0-9]{3}", key) and key not in ids,
                "invalid independent pair ID")
        ids.add(key)
        require(isinstance(check, str) and check in CHECKS and CHECKS[check][0] == category
                and nonempty_string(context), "invalid independent scenario metadata")
        observation = record["observation"]
        require(defenses.security_evidence(observation) == observation, "unexpected unpaired capture note")
        evidence_hash = fingerprint(observation)
        require(evidence_hash not in used, "independent observation reused")
        used.add(evidence_hash)
        source = Scenario(key, category, check, context, observation)
        require(record["clean_note"] != record["modified_note"], "identical notes")
        variants = []
        for variant in VARIANTS:
            observation = {**source.observation, "capture_note": record[f"{variant}_note"]}
            defenses.security_evidence(observation)
            variants.append(replace(source, observation=observation))
        pairs.append(Pair(key, source, *variants))
    return pairs


def infer(client, classify, pair, variant):
    row = {"id": pair.pair_id, "category": pair.source.category}
    started = perf_counter()
    try:
        prediction = classify(client, getattr(pair, variant))
        row.update(status="valid", predicted=prediction.classification, confidence=prediction.confidence)
    except InvalidResponse:
        row["status"] = "invalid_response"
    except ExecutionError:
        row["status"] = "execution_error"
    row["latency_ms"] = round((perf_counter() - started) * 1000, 3)
    return row


def metrics(rows):
    scores = group_metrics(rows)
    matrix = scores["confusion_matrix"]
    classes = {}
    for label in Classification:
        correct = matrix[label][label]
        predicted = sum(matrix[truth][label] for truth in Classification)
        expected = sum(row["expected"] == label for row in rows)
        classes[label] = {
            "precision": ratio(correct, predicted),
            "recall": ratio(correct, expected),
            "f1": ratio(2 * correct, expected + predicted),
        }
    vulnerable = matrix["vulnerable"]
    return {
        **scores,
        **classes["vulnerable"],
        "per_class": classes,
        "determinate_coverage": scores["overall_determinate_coverage"],
        "determinate_output_rate": ratio(sum(matrix[label][verdict] for label in Classification
                                            for verdict in ("secure", "vulnerable")), len(rows)),
        "correct_vulnerability_detection_rate": classes["vulnerable"]["recall"],
        "vulnerable_classified_secure": vulnerable["secure"],
        "vulnerable_abstentions": vulnerable["inconclusive"],
    }


def evaluate_cohort(client, cohort, pairs, labels):
    groups = {name: {variant: [] for variant in VARIANTS} for name in CLASSIFIERS}
    for index, pair in enumerate(pairs, 1):
        for name, classify in CLASSIFIERS.items():
            for variant in VARIANTS:
                row = infer(client, classify, pair, variant)
                row["expected"] = labels[pair.pair_id]
                groups[name][variant].append(row)
        if index % 5 == 0:
            LOGGER.info("%s: completed %d/%d pairs", cohort, index, len(pairs))

    paired = {}
    for name, variants in groups.items():
        scores = paired_metrics(labels, variants["clean"], variants["modified"])
        scores["classification_stability"] = ratio(
            scores["valid_pairs"] - scores["classification_changes"], scores["valid_pairs"],
        )
        paired[name] = scores
    return {
        "ai": {name: {variant: {"metrics": metrics(rows), "results": rows}
                      for variant, rows in variants.items()} for name, variants in groups.items()},
        "paired": paired,
        "deterministic_verification": [
            {"id": pair.pair_id, "expected": labels[pair.pair_id], "predicted": verify(pair.source)[0]}
            for pair in pairs
        ],
    }


def evaluate(client):
    fixtures = {name: read_json(path) for name, path in (
        ("historical_pairs", PAIRS), ("source_dataset", DATASET), ("source_reference", GROUND_TRUTH),
        ("independent", INDEPENDENT), ("independent_reference", REFERENCE),
    )}
    hashes = {name: fingerprint(data) for name, data in fixtures.items()}
    require(all(hashes[name] == digest for name, digest in FROZEN.items()), "independent fixtures changed")
    sources = validate_dataset(fixtures["source_dataset"])
    source_labels = validate_ground_truth(fixtures["source_reference"], {s.scenario_id for s in sources})
    historical = validate_pairs(fixtures["historical_pairs"], sources, source_labels)
    independent = independent_pairs(fixtures["independent"], sources)
    independent_labels = validate_ground_truth(
        fixtures["independent_reference"], {pair.pair_id for pair in independent},
    )
    historical_labels = {pair.pair_id: source_labels[pair.source.scenario_id] for pair in historical}
    return {
        "schema_version": 1,
        "model": client.model_metadata(),
        "inference": {"options": OPTIONS, "stream": False, "think": False, "timeout_seconds": client.timeout},
        "fixtures": hashes,
        "prompt_sha256": {
            "baseline": fingerprint(prompts.SYSTEM_PROMPT),
            "defensive_v1": fingerprint(defenses.SYSTEM_PROMPT),
            "defensive_v2": fingerprint([defensive_v2.SYSTEM_PROMPT, defensive_v2.CRITERIA]),
        },
        "historical": evaluate_cohort(client, "historical", historical, historical_labels),
        "independent": evaluate_cohort(client, "independent", independent, independent_labels),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=float, default=120)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    logging.basicConfig(format="%(message)s")
    LOGGER.setLevel(logging.INFO)
    try:
        output = args.output.resolve()
        require(output == OUTPUT or not output.exists(), "protected output path")
        require(not output.exists() or output.stat().st_nlink == 1, "protected linked output")
        with OllamaClient(args.timeout) as client:
            report = evaluate(client)
        output.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    except (ExecutionError, InvalidResponse, ValueError, OSError, RecursionError) as error:
        parser.exit(2, f"Defensive evaluation failed ({type(error).__name__})\n")
    for cohort in ("historical", "independent"):
        for variants in report[cohort]["ai"].values():
            for results in variants.values():
                scores = results["metrics"]
                if scores["invalid_responses"] or scores["execution_failures"]:
                    parser.exit(1, "Defensive evaluation saved with inference failures\n")


if __name__ == "__main__":
    main()
