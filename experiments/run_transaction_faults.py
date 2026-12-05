#!/usr/bin/env python3
"""Fault-injection test of the release transaction linearization point."""

from __future__ import annotations

import argparse
import json
import random
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from methods.release_transaction import InjectedCrash, ReleaseStore  # noqa: E402


CRASH_POINTS = [
    "after_journal",
    "after_artifact",
    "after_verified",
    "after_pointer_temp",
    "after_pointer_replace",
    "after_commit_record",
]


def candidate(epoch: int, valid: bool = True) -> dict:
    return {
        "epoch": epoch,
        "projection_hash": f"p-{epoch}",
        "content_hash": f"c-{epoch}",
        "all_receipts_valid": valid,
    }


def valid(candidate_value: dict) -> bool:
    return bool(candidate_value["all_receipts_valid"])


def test_crash(point: str) -> dict:
    with tempfile.TemporaryDirectory() as temp:
        store = ReleaseStore(Path(temp))
        store.publish(candidate(1), verify_candidate=valid)
        before = store.active()
        crashed = False
        try:
            store.publish(candidate(2), verify_candidate=valid, crash_at=point)
        except InjectedCrash:
            crashed = True
        store = ReleaseStore(Path(temp))
        recovery = store.recover()
        after = store.active()
        expected_epoch = 2 if point in ("after_pointer_replace", "after_commit_record") else 1
        return {
            "point": point,
            "crashed": crashed,
            "before_epoch": before["epoch"],
            "after_epoch": after["epoch"],
            "expected_epoch": expected_epoch,
            "pass": crashed and after["epoch"] == expected_epoch,
            "recovery": recovery,
        }


def test_invalid_candidate() -> dict:
    with tempfile.TemporaryDirectory() as temp:
        store = ReleaseStore(Path(temp))
        store.publish(candidate(1), verify_candidate=valid)
        result = store.publish(candidate(2, valid=False), verify_candidate=valid)
        return {
            "verdict": result["state"],
            "active_epoch": store.active()["epoch"],
            "pass": result["state"] == "ABORTED" and store.active()["epoch"] == 1,
        }


def test_concurrent_candidates() -> dict:
    """Issue 20 contending epochs through independent store handles."""
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        ReleaseStore(root).publish(candidate(1), verify_candidate=valid)
        epochs = list(range(2, 22))
        random.Random(20261011).shuffle(epochs)

        def submit(epoch: int) -> dict:
            state = ReleaseStore(root).publish(candidate(epoch), verify_candidate=valid)
            return {"epoch": epoch, "state": state["state"]}

        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(submit, epochs))
        final = ReleaseStore(root).active()
        committed = [row["epoch"] for row in outcomes if row["state"] == "COMMITTED"]
        return {
            "submitted_epochs": epochs,
            "outcomes": outcomes,
            "committed_epochs": committed,
            "active_epoch": final["epoch"],
            "pass": final["epoch"] == max(epochs)
            and all(a < b for a, b in zip(committed, committed[1:])),
            "scope": "Concurrent threads with independent file handles and an OS byte-range lock.",
        }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    crash_rows = [test_crash(point) for point in CRASH_POINTS]
    invalid = test_invalid_candidate()
    concurrent = test_concurrent_candidates()
    result = {
        "evidence_class": "local_filesystem_fault_injection",
        "crash_rows": crash_rows,
        "invalid_candidate": invalid,
        "arrival_order": concurrent,
        "all_passed": all(row["pass"] for row in crash_rows) and invalid["pass"] and concurrent["pass"],
        "scope_warning": "Reference state machine only; power-loss durability and multi-process mutual exclusion require platform testing.",
    }
    Path(args.output).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["all_passed"] else 1)


if __name__ == "__main__":
    main()

