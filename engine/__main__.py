"""Run SEC-002 against the local laboratory."""

import argparse
from dataclasses import asdict
import json
import os
import logging
from pathlib import Path
import sys
from time import perf_counter

import httpx

from .checks import DISCLOSURE, HEALTH, SECURITY_CONTRACTS, Result, Status, summarize
from .client import ORIGIN, LaboratoryClient, ScopeError, validate_origin, validate_timeout
from .read_only import ADMIN_REQUIRED_IDS, REQUIRED_IDS, run_admin_read, run_read_only


def check_health(client: LaboratoryClient) -> Result:
    started = perf_counter()
    try:
        status_code, raw_body = client.health()
    except httpx.TimeoutException:
        return HEALTH.result(Status.ERROR, "HTTP request timed out", (perf_counter() - started) * 1000)
    except httpx.RequestError:
        return HEALTH.result(Status.ERROR, "HTTP transport failed", (perf_counter() - started) * 1000)
    except ScopeError:
        return HEALTH.result(Status.ERROR, "HTTP request was blocked by scope enforcement",
                             (perf_counter() - started) * 1000)

    try:
        body = json.loads(raw_body) if raw_body is not None else None
        return HEALTH.evaluate(status_code, body, duration_ms=(perf_counter() - started) * 1000)
    except (ValueError, RecursionError):
        return HEALTH.result(Status.FAIL, "Health response contained invalid JSON",
                             (perf_counter() - started) * 1000, {"status_code": status_code})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check the SEC-001 loopback laboratory")
    parser.add_argument("--target", required=True, metavar="ORIGIN")
    parser.add_argument("--timeout", type=float, default=5.0, metavar="SECONDS")
    parser.add_argument("--output", type=Path, required=True, metavar="PATH")
    parser.add_argument("--read-only", action="store_true", help="Check synthetic Alice login and reads")
    parser.add_argument("--include-admin", action="store_true", help="Include the authorized administrator read")
    args = parser.parse_args(argv)
    if args.include_admin and not args.read_only:
        parser.error("--include-admin requires --read-only")
    required_ids = REQUIRED_IDS if args.read_only else set()
    if args.include_admin:
        required_ids = required_ids | ADMIN_REQUIRED_IDS
    try:
        validate_origin(args.target)
        validate_timeout(args.timeout)
    except ValueError as exc:
        parser.error(str(exc))

    # HTTPX diagnostics can include server-controlled HTTP reason phrases.
    previous_threshold = logging.root.manager.disable
    logging.disable(sys.maxsize)
    try:
        with LaboratoryClient(args.target, args.timeout) as client:
            results = [check_health(client)]
            if args.read_only:
                results.extend(run_read_only(client, os.environ.get("SEC001_ALICE_PASSWORD"), results[0]))
            if args.include_admin:
                results.extend(run_admin_read(client, os.environ.get("SEC001_ADMIN_PASSWORD"), results[0]))
    finally:
        logging.disable(previous_threshold)

    results.extend(
        contract.result(Status.SKIPPED, "Covered by offline fixtures only")
        for contract in (*SECURITY_CONTRACTS, DISCLOSURE)
        if contract.test_id not in required_ids
    )
    execution_mode = "live_read_only" if args.read_only else "live_health"
    if args.include_admin:
        execution_mode = "live_read_only_with_admin"
    report = {
        "schema_version": 1,
        "execution_mode": execution_mode,
        "target": ORIGIN,
        "summary": summarize(results),
        "results": [asdict(result) for result in results],
    }
    try:
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except OSError:
        print("Could not write the assessment report", file=sys.stderr)
        return 2
    return int(any(
        result.status in (Status.FAIL, Status.ERROR)
        or (result.test_id in required_ids and result.status != Status.PASS)
        for result in results
    ))


if __name__ == "__main__":
    sys.exit(main())
