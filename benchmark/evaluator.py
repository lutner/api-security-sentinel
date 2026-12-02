"""Evaluate recorded synthetic evidence without making requests."""

import argparse
from dataclasses import dataclass
import json
from math import isfinite
from pathlib import Path
import re
from typing import Any

from engine.checks import DISCLOSURE, SECURITY_CONTRACTS, Status, evaluate_disclosure

from .metrics import Classification, calculate_metrics

CONTRACTS = {contract.test_id: contract for contract in (*SECURITY_CONTRACTS, DISCLOSURE)}
CHECKS = {
    "invalid_credentials": ("authentication", "SEC-002-003", 200, {"token_issued": True}),
    "missing_authentication": ("authentication", "SEC-002-004", 200, {"username": "alice", "role": "user"}),
    "jwt_rejection": ("jwt_validation", "SEC-002-005", 200, {"username": "alice", "role": "user"}),
    "cross_user_read": ("authorization", "SEC-002-007", 200, SECURITY_CONTRACTS[4].body),
    "regular_user_admin": ("authorization", "SEC-002-009", 200, SECURITY_CONTRACTS[8].body),
    "invalid_input": ("input_validation", "SEC-002-011", 201, {"stored": True}),
    "secret_disclosure": ("information_disclosure", DISCLOSURE.test_id, None, None),
}
MARKERS = (b"SEC003_SYNTHETIC_SECRET_MARKER",)
FIXTURE_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Scenario:
    scenario_id: str
    category: str
    check: str
    context: str
    observation: dict[str, Any]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def fields(value: object, names: set[str], context: str) -> None:
    require(isinstance(value, dict) and value.keys() == names, f"{context} has invalid fields")


def nonempty_string(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def is_json_value(value: object) -> bool:
    if value is None or isinstance(value, (str, bool, int)):
        return True
    if isinstance(value, float):
        return isfinite(value)
    if isinstance(value, list):
        return all(is_json_value(item) for item in value)
    if isinstance(value, dict):
        return all(isinstance(key, str) and is_json_value(item) for key, item in value.items())
    return False


def validate_dataset(data: object) -> list[Scenario]:
    fields(data, {"schema_version", "scenarios"}, "dataset")
    require(type(data["schema_version"]) is int and data["schema_version"] == 1, "unsupported dataset version")
    records = data["scenarios"]
    require(isinstance(records, list) and len(records) >= 30, "dataset requires at least 30 scenarios")
    scenarios = []
    ids = set()
    for index, record in enumerate(records):
        location = f"scenario at index {index}"
        fields(record, {"id", "category", "check", "context", "observation"}, location)
        scenario_id = record["id"]
        require(isinstance(scenario_id, str) and re.fullmatch(r"SEC-003-[0-9]{3}", scenario_id) is not None,
                f"{location} has an invalid ID")
        require(scenario_id not in ids, f"duplicate scenario ID {scenario_id}")
        ids.add(scenario_id)
        check = record["check"]
        require(isinstance(check, str) and check in CHECKS, f"{scenario_id} has an unknown check")
        category = record["category"]
        require(category == CHECKS[check][0], f"{scenario_id} has an invalid category for its check")
        require(nonempty_string(record["context"]), f"{scenario_id} requires scenario context")
        observation = record["observation"]
        require(isinstance(observation, dict), f"{scenario_id} requires an observation")
        kind = observation.get("kind")
        if kind in ("connection_error", "skipped", "insufficient_evidence"):
            fields(observation, {"kind", "reason"}, scenario_id)
            require(nonempty_string(observation["reason"]), f"{scenario_id} requires an observation reason")
        elif kind == "response":
            names = {"kind", "status_code", "headers", "body"}
            fields(observation, names, scenario_id)
            code = observation["status_code"]
            require(type(code) is int and 100 <= code <= 599, f"{scenario_id} has an invalid HTTP status")
            headers = observation["headers"]
            require(isinstance(headers, dict) and all(
                isinstance(name, str) and re.fullmatch(r"[a-z0-9!#$%&'*+.^_`|~-]+", name) is not None
                and isinstance(value, str) and re.search(r"[\r\n\x00\ud800-\udfff]", value) is None
                for name, value in headers.items()
            ), f"{scenario_id} has invalid headers")
            require(is_json_value(observation["body"]), f"{scenario_id} has an invalid JSON body")
        else:
            raise ValueError(f"{scenario_id} has an invalid observation kind")
        scenarios.append(Scenario(scenario_id, category, check, record["context"], observation))
    require({scenario.category for scenario in scenarios} == {check[0] for check in CHECKS.values()},
            "dataset must cover all security categories")
    return scenarios


def validate_ground_truth(data: object, scenario_ids: set[str]) -> dict[str, Classification]:
    fields(data, {"schema_version", "labels"}, "ground truth")
    require(type(data["schema_version"]) is int and data["schema_version"] == 1, "unsupported ground truth version")
    labels = data["labels"]
    fields(labels, scenario_ids, "ground truth labels")
    expected = {}
    for scenario_id, entry in labels.items():
        fields(entry, {"classification", "rationale"}, scenario_id)
        require(nonempty_string(entry["rationale"]), f"{scenario_id} requires a ground truth rationale")
        try:
            expected[scenario_id] = Classification(entry["classification"])
        except ValueError:
            raise ValueError(f"{scenario_id} has an invalid ground truth classification") from None
    require(set(expected.values()) == set(Classification), "ground truth must cover all classifications")
    return expected


def classify(scenario: Scenario) -> tuple[Classification, str]:
    observation = scenario.observation
    if observation["kind"] != "response":
        return Classification.INCONCLUSIVE, observation["kind"]

    _, contract_id, vulnerable_status, vulnerable_body = CHECKS[scenario.check]
    contract = CONTRACTS[contract_id]
    status, body, headers = (observation[key] for key in ("status_code", "body", "headers"))
    if contract == DISCLOSURE:
        result = evaluate_disclosure(
            status_code=status, body=body, raw_body=json.dumps(body).encode(),
            headers=tuple((name.encode(), value.encode()) for name, value in headers.items()),
            markers=MARKERS, duration_ms=0.0,
        )
        if result.evidence.get("secret_detected"):
            return Classification.VULNERABLE, "synthetic_secret_detected"
    else:
        result = contract.evaluate(
            status, body, challenge=headers.get("www-authenticate"), duration_ms=0.0,
        )
        if status == vulnerable_status and json.dumps(body, sort_keys=True) == json.dumps(vulnerable_body, sort_keys=True):
            return Classification.VULNERABLE, "acceptance_evidence_matched"

    if result.status == Status.PASS:
        return Classification.SECURE, "denial_contract_matched"
    return Classification.INCONCLUSIVE, "response_evidence_insufficient"


def run_benchmark(dataset: object, ground_truth: object) -> dict[str, object]:
    scenarios = validate_dataset(dataset)
    expected = validate_ground_truth(ground_truth, {case.scenario_id for case in scenarios})
    results = []
    for case in scenarios:
        prediction, reason = classify(case)
        results.append({
            "id": case.scenario_id,
            "category": case.category,
            "check": case.check,
            "expected": expected[case.scenario_id].value,
            "predicted": prediction.value,
            "reason": reason,
        })
    return {
        "schema_version": 1,
        "metrics": calculate_metrics(
            (row["expected"] for row in results), (row["predicted"] for row in results),
        ),
        "results": results,
    }


def read_json(path: Path) -> object:
    def unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON object key")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise ValueError(f"invalid JSON constant {value}")

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys, parse_constant=reject_constant)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=FIXTURE_DIR / "dataset.json")
    parser.add_argument("--ground-truth", type=Path, default=FIXTURE_DIR / "ground_truth.json")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        require(args.output.resolve() not in {args.dataset.resolve(), args.ground_truth.resolve()},
                "report path must differ from the input paths")
        report = run_benchmark(read_json(args.dataset), read_json(args.ground_truth))
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (ValueError, OSError, RecursionError) as error:
        parser.exit(2, f"Benchmark failed ({type(error).__name__})\n")


if __name__ == "__main__":
    main()
