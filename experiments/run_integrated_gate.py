#!/usr/bin/env python3
"""Two-signer modular v2 gate with real local commit and negative controls."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import secrets
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from methods.dnssec_challenge import dnskey_fingerprint, make_challenge_rrsig  # noqa: E402
from methods.release_gate_v2 import (  # noqa: E402
    SignerEvidence, assignment_hash, projection_hash, publish_verified, witness_root,
)
from methods.release_transaction import ReleaseStore  # noqa: E402
from methods.verifiable_release_v2 import (  # noqa: E402
    authorize_attestation_key, generate_rsa_private, make_receipt, sign,
)


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def run() -> dict:
    authority = generate_rsa_private()
    signer_keys = {
        name: {"zsk": generate_rsa_private(), "ksk": generate_rsa_private()}
        for name in ("A", "B")
    }
    attest_keys = {name: generate_rsa_private() for name in ("A", "B")}
    rrsets = {"soa": b"soa-rdata", "www": b"www-rdata"}
    assignments = {
        name: {"soa": keys["zsk"].public_key(), "www": keys["ksk"].public_key()}
        for name, keys in signer_keys.items()
    }
    candidate = {
        "zone": "example.test.", "epoch": 2, "model": "I",
        "projection_hash": projection_hash(assignments),
        "content_hash": digest(b"soa-rdata|www-rdata"),
        "assignment_hashes": {name: assignment_hash(assignments[name]) for name in signer_keys},
        "witness_roots": {},
    }
    now = 1_800_000_000
    evidence = {}
    for name in signer_keys:
        signer_witnesses = {
            rid: sign(signer_keys[name]["zsk" if rid == "soa" else "ksk"], raw)
            for rid, raw in rrsets.items()
        }
        candidate["witness_roots"][name] = witness_root(rrsets, signer_witnesses)
        nonce = secrets.token_bytes(16)
        authorization = authorize_attestation_key(
            signer=name, zone=candidate["zone"], authority_private=authority,
            attestation_public=attest_keys[name].public_key(),
            valid_from_epoch=1, valid_until_epoch=10,
        )
        challenges = {
            dnskey_fingerprint(key.public_key()): make_challenge_rrsig(
                key, zone=candidate["zone"], epoch=2, nonce=nonce,
                inception=now - 60, expiration=now + 3600,
            ) for key in signer_keys[name].values()
        }
        receipt = make_receipt(
            signer=name, zone=candidate["zone"], epoch=2, model="I",
            projection_hash=candidate["projection_hash"],
            content_hash=candidate["content_hash"], nonce=nonce.hex(),
            assignment_hash=candidate["assignment_hashes"][name],
            witness_root_value=candidate["witness_roots"][name],
            witness_count=len(rrsets), authorization=authorization,
            attestation_private=attest_keys[name],
        )
        evidence[name] = SignerEvidence(
            authorization, receipt, challenges, nonce,
            signer_witnesses,
        )

    def decision(local_evidence: dict[str, SignerEvidence], local_candidate: dict | None = None) -> tuple[str, int | None]:
        with tempfile.TemporaryDirectory() as temp:
            store = ReleaseStore(Path(temp))
            store.publish({"epoch": 1, "zone": "example.test."}, verify_candidate=lambda _candidate: True)
            result = publish_verified(
                store, candidate=local_candidate or candidate, rrsets=rrsets, assignments=assignments,
                evidence=local_evidence, authority_public=authority.public_key(), now=now,
            )
            return result["state"], store.active()["epoch"]

    scenarios = {"healthy_independent": decision(evidence)}
    missing = dict(evidence)
    missing["B"] = copy.copy(evidence["B"])
    missing["B"] = SignerEvidence(
        missing["B"].authorization, missing["B"].receipt,
        missing["B"].challenges, missing["B"].nonce, {},
    )
    scenarios["missing_b_witnesses"] = decision(missing)
    wrong = dict(evidence)
    wrong["B"] = SignerEvidence(
        wrong["B"].authorization, wrong["B"].receipt,
        wrong["B"].challenges, wrong["B"].nonce, evidence["A"].witnesses,
    )
    scenarios["a_masks_bad_b"] = decision(wrong)
    replay = dict(evidence)
    replay["B"] = SignerEvidence(
        replay["B"].authorization, replay["B"].receipt,
        replay["B"].challenges, secrets.token_bytes(16), replay["B"].witnesses,
    )
    scenarios["replayed_b_nonce"] = decision(replay)
    bad_receipt = dict(evidence)
    changed = dict(bad_receipt["B"].receipt, content_hash="0" * 64)
    bad_receipt["B"] = SignerEvidence(
        bad_receipt["B"].authorization, changed,
        bad_receipt["B"].challenges, bad_receipt["B"].nonce,
        bad_receipt["B"].witnesses,
    )
    scenarios["tampered_b_receipt"] = decision(bad_receipt)
    scenarios["tampered_candidate_content"] = decision(
        evidence, dict(candidate, content_hash="0" * 64)
    )
    scenarios["tampered_witness_root"] = decision(
        evidence, dict(candidate, witness_roots={**candidate["witness_roots"], "B": "0" * 64})
    )
    scenarios["tampered_assignment"] = decision(
        evidence, dict(candidate, assignment_hashes={**candidate["assignment_hashes"], "B": "0" * 64})
    )
    scenarios["tampered_projection"] = decision(
        evidence, dict(candidate, projection_hash="0" * 64)
    )
    missing_challenge = dict(evidence)
    missing_challenge["B"] = SignerEvidence(
        evidence["B"].authorization, evidence["B"].receipt,
        dict(list(evidence["B"].challenges.items())[:1]),
        evidence["B"].nonce, evidence["B"].witnesses,
    )
    scenarios["missing_b_key_challenge"] = decision(missing_challenge)
    independent_key_overlap = {
        "A": assignments["A"],
        "B": {name: key for name, key in assignments["A"].items()},
    }
    with tempfile.TemporaryDirectory() as temp:
        store = ReleaseStore(Path(temp))
        store.publish({"epoch": 1, "zone": "example.test."}, verify_candidate=lambda _candidate: True)
        result = publish_verified(
            store, candidate=candidate, rrsets=rrsets,
            assignments=independent_key_overlap,
            evidence=evidence, authority_public=authority.public_key(), now=now,
        )
        scenarios["independent_key_overlap"] = (result["state"], store.active()["epoch"])
    expected = {
        "healthy_independent": ("COMMITTED", 2),
        "missing_b_witnesses": ("ABORTED", 1),
        "a_masks_bad_b": ("ABORTED", 1),
        "replayed_b_nonce": ("ABORTED", 1),
        "tampered_b_receipt": ("ABORTED", 1),
        "tampered_candidate_content": ("ABORTED", 1),
        "tampered_witness_root": ("ABORTED", 1),
        "tampered_assignment": ("ABORTED", 1),
        "tampered_projection": ("ABORTED", 1),
        "independent_key_overlap": ("ABORTED", 1),
        "missing_b_key_challenge": ("ABORTED", 1),
    }
    passed = {name: tuple(scenarios[name]) == verdict for name, verdict in expected.items()}
    return {
        "evidence_class": "integrated_software_reference_gate",
        "scope_warning": "Synthetic RRset bytes and software RSA; no HSM, DNS server, resolver, DS-chain, or physical endpoint attribution.",
        "scenarios": scenarios,
        "passed": passed,
        "all_passed": all(passed.values()),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    result = run()
    Path(args.output).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["all_passed"] else 1)


if __name__ == "__main__":
    main()
