#!/usr/bin/env python3
"""RSA witness-generation and verification scaling on generated RRset payloads."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import statistics
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from methods.verifiable_release_v2 import (  # noqa: E402
    generate_rsa_private,
    sign,
    verify,
    witness_leaf,
)


def payload(index: int, payload_bytes: int) -> bytes:
    prefix = f"rrset-{index:08d}|A|300|192.0.2.{index % 251 + 1}|".encode()
    return prefix + b"x" * max(0, payload_bytes - len(prefix))


def one_run(count: int, payload_bytes: int) -> dict:
    key = generate_rsa_private()
    public = key.public_key()
    with tempfile.TemporaryDirectory() as temp:
        fixture = Path(temp) / "signed_rrsets.jsonl"
        start = time.perf_counter()
        with fixture.open("w", encoding="ascii", newline="\n") as handle:
            for idx in range(count):
                rid = f"rrset-{idx:08d}"
                raw = payload(idx, payload_bytes)
                signature = sign(key, raw)
                handle.write(json.dumps({
                    "rrset_id": rid,
                    "payload_b64": base64.b64encode(raw).decode(),
                    "signature_b64": base64.b64encode(signature).decode(),
                }, separators=(",", ":")) + "\n")
        fixture_generation_seconds = time.perf_counter() - start
        fixture_bytes = fixture.stat().st_size

        # The gate reads an already signed artifact.  It validates every
        # signature while retaining only leaf hashes, rather than loading all
        # RRSIG material into memory or duplicating it in the receipt archive.
        tracemalloc.start()
        start = time.perf_counter()
        failures = 0
        transcript = hashlib.sha256()
        with fixture.open("r", encoding="ascii") as handle:
            for line in handle:
                row = json.loads(line)
                raw = base64.b64decode(row["payload_b64"])
                signature = base64.b64decode(row["signature_b64"])
                if not verify(public, signature, raw):
                    failures += 1
                leaf = witness_leaf(row["rrset_id"], raw, signature)
                transcript.update(len(leaf).to_bytes(8, "big"))
                transcript.update(leaf)
        verify_seconds = time.perf_counter() - start

        start = time.perf_counter()
        root = transcript.hexdigest()
        commitment_seconds = time.perf_counter() - start
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
    witness_bytes = count * (payload_bytes + 256 + len("rrset-00000000"))
    receipt_binding_bytes = 32 + 32 + 32 + 8 + 256
    return {
        "rrsets": count,
        "payload_bytes": payload_bytes,
        "signature_bytes_each": 256,
        "signed_fixture_bytes": fixture_bytes,
        "raw_witness_bytes_estimate": witness_bytes,
        "receipt_binding_bytes_estimate": receipt_binding_bytes,
        "archive_model": "signed artifact retained once; release record stores hashes/root/count/signature rather than duplicating every witness",
        "fixture_generation_seconds_not_gate_overhead": fixture_generation_seconds,
        "gate_verify_seconds": verify_seconds,
        "gate_commitment_finalization_seconds": commitment_seconds,
        "gate_total_seconds": verify_seconds + commitment_seconds,
        "gate_verify_rrsets_per_second": count / verify_seconds,
        "gate_python_peak_bytes": peak,
        "verification_failures": failures,
        "streaming_witness_commitment": root,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sizes", default="100,1000,10000")
    parser.add_argument("--payload-bytes", type=int, default=96)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    rows = []
    for count in [int(x) for x in args.sizes.split(",")]:
        runs = [one_run(count, args.payload_bytes) for _ in range(args.repetitions)]
        summary = dict(runs[0])
        for metric in ("fixture_generation_seconds_not_gate_overhead", "gate_verify_seconds", "gate_commitment_finalization_seconds", "gate_total_seconds", "gate_verify_rrsets_per_second", "gate_python_peak_bytes"):
            summary[metric] = statistics.median(run[metric] for run in runs)
        summary["repetitions"] = args.repetitions
        summary["runs"] = runs
        rows.append(summary)
        print(json.dumps({k: v for k, v in summary.items() if k != "runs"}))
    result = {
        "evidence_class": "generated_rrset_cryptographic_scaling",
        "scope_warning": "Generated payloads and software RSA; not a production-zone or HSM throughput measurement.",
        "rows": rows,
    }
    Path(args.output).write_text(json.dumps(result, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()

