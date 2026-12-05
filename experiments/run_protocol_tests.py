#!/usr/bin/env python3
"""Adversarial unit tests for delegated release-attestation receipts."""

from __future__ import annotations

import argparse
import json
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from methods.verifiable_release_v2 import (  # noqa: E402
    authorize_attestation_key,
    generate_rsa_private,
    make_receipt,
    sign,
    verify_assigned_witnesses,
    verify_receipt,
)
from methods.dnssec_challenge import (  # noqa: E402
    challenge_txt_rrset,
    dnskey_fingerprint,
    make_challenge_rrsig,
    verify_challenge_rrsig,
)


def run() -> dict:
    authority = generate_rsa_private()
    att = generate_rsa_private()
    wrong_att = generate_rsa_private()
    authorization = authorize_attestation_key(
        signer="signer-a",
        zone="example.test.",
        authority_private=authority,
        attestation_public=att.public_key(),
        valid_from_epoch=10,
        valid_until_epoch=20,
    )
    base = dict(
        signer="signer-a",
        zone="example.test.",
        epoch=12,
        model="R",
        projection_hash="a" * 64,
        content_hash="b" * 64,
        nonce=secrets.token_hex(16),
        assignment_hash="c" * 64,
        witness_root_value="d" * 64,
        witness_count=100,
        authorization=authorization,
    )
    honest = make_receipt(**base, attestation_private=att)
    expected = {
        "signer": "signer-a",
        "zone": "example.test.",
        "epoch": 12,
        "model": "R",
        "projection_hash": "a" * 64,
        "content_hash": "b" * 64,
        "nonce": base["nonce"],
        "assignment_hash": "c" * 64,
        "witness_root": "d" * 64,
        "witness_count": 100,
        "authorization_key_id": authorization.attestation_key_id,
    }
    cases = {}
    cases["honest"] = verify_receipt(
        honest, authorization, authority.public_key(), expected=expected
    )

    replay_expected = dict(expected, epoch=13, nonce=secrets.token_hex(16))
    cases["cross_epoch_replay"] = verify_receipt(
        honest, authorization, authority.public_key(), expected=replay_expected
    )

    wrong_key_receipt = make_receipt(**base, attestation_private=wrong_att)
    cases["unauthorized_attestation_key"] = verify_receipt(
        wrong_key_receipt, authorization, authority.public_key(), expected=expected
    )

    expired = make_receipt(**dict(base, epoch=21), attestation_private=att)
    cases["expired_authorization"] = verify_receipt(
        expired,
        authorization,
        authority.public_key(),
        expected=dict(expected, epoch=21),
    )

    tampered = dict(honest, content_hash="e" * 64)
    cases["tampered_content_hash"] = verify_receipt(
        tampered,
        authorization,
        authority.public_key(),
        expected=dict(expected, content_hash="e" * 64),
    )

    passed = {
        "honest_accepted": not cases["honest"],
        "replay_rejected": bool(cases["cross_epoch_replay"]),
        "wrong_key_rejected": bool(cases["unauthorized_attestation_key"]),
        "expired_rejected": bool(cases["expired_authorization"]),
        "tamper_rejected": bool(cases["tampered_content_hash"]),
    }
    rrsets = {"soa": b"canonical-soa", "www": b"canonical-www"}
    a_key = generate_rsa_private()
    b_key = generate_rsa_private()
    assignments = {
        "A": {name: a_key.public_key() for name in rrsets},
        "B": {name: b_key.public_key() for name in rrsets},
    }
    healthy_witnesses = {
        "A": {name: sign(a_key, value) for name, value in rrsets.items()},
        "B": {name: sign(b_key, value) for name, value in rrsets.items()},
    }
    witness_cases = {
        "healthy_independent": verify_assigned_witnesses(
            assignments=assignments, rrsets=rrsets, witnesses=healthy_witnesses
        ),
        "healthy_a_masks_bad_b": verify_assigned_witnesses(
            assignments=assignments,
            rrsets=rrsets,
            witnesses={"A": healthy_witnesses["A"], "B": healthy_witnesses["A"]},
        ),
        "missing_b_coverage": verify_assigned_witnesses(
            assignments=assignments,
            rrsets=rrsets,
            witnesses={"A": healthy_witnesses["A"], "B": {}},
        ),
    }
    passed["independent_assignments_accepted"] = all(
        not value for value in witness_cases["healthy_independent"].values()
    )
    passed["merged_masking_rejected"] = bool(
        witness_cases["healthy_a_masks_bad_b"]["B"]
    )
    passed["missing_coverage_rejected"] = bool(
        witness_cases["missing_b_coverage"]["B"]
    )
    challenge_key = generate_rsa_private()
    other_challenge_key = generate_rsa_private()
    challenge_nonce = secrets.token_bytes(16)
    challenge_epoch = 12
    now = 1_800_000_000
    challenge = make_challenge_rrsig(
        challenge_key,
        zone="example.test.",
        epoch=challenge_epoch,
        nonce=challenge_nonce,
        inception=now - 60,
        expiration=now + 3600,
    )
    check_args = dict(zone="example.test.", epoch=challenge_epoch, nonce=challenge_nonce, now=now)
    challenge_cases = {
        "honest": verify_challenge_rrsig(challenge_key.public_key(), challenge, **check_args),
        "wrong_key": verify_challenge_rrsig(other_challenge_key.public_key(), challenge, **check_args),
        "replayed_nonce": verify_challenge_rrsig(
            challenge_key.public_key(), challenge, **dict(check_args, nonce=secrets.token_bytes(16))
        ),
        "replayed_epoch": verify_challenge_rrsig(
            challenge_key.public_key(), challenge, **dict(check_args, epoch=13)
        ),
        "expired": verify_challenge_rrsig(
            challenge_key.public_key(), challenge, **dict(check_args, now=now + 3601)
        ),
        "wrong_zone": verify_challenge_rrsig(
            challenge_key.public_key(), challenge, **dict(check_args, zone="wrong.test.")
        ),
        "tampered_signature": verify_challenge_rrsig(
            challenge_key.public_key(),
            type(challenge)(challenge.owner, challenge.rrset_wire, challenge.rrsig_rdata[:-1] + bytes([challenge.rrsig_rdata[-1] ^ 1])),
            **check_args,
        ),
    }
    expected_owner, expected_rrset = challenge_txt_rrset(
        zone="example.test.", epoch=challenge_epoch, nonce=challenge_nonce
    )
    passed["fresh_dnssec_challenge_accepted"] = challenge_cases["honest"]
    passed["challenge_wrong_key_rejected"] = not challenge_cases["wrong_key"]
    passed["challenge_replay_rejected"] = not challenge_cases["replayed_nonce"] and not challenge_cases["replayed_epoch"]
    passed["challenge_expired_rejected"] = not challenge_cases["expired"]
    passed["challenge_wrong_zone_rejected"] = not challenge_cases["wrong_zone"]
    passed["challenge_signature_tamper_rejected"] = not challenge_cases["tampered_signature"]
    return {
        "evidence_class": "software_reference_protocol_test",
        "cases": cases,
        "witness_cases": witness_cases,
        "challenge_cases": challenge_cases,
        "challenge_fixture": {
            "algorithm": 8,
            "rr_type": "TXT",
            "owner": expected_owner,
            "rrset_wire_bytes": len(expected_rrset),
            "dnskey_wire_fingerprint": dnskey_fingerprint(challenge_key.public_key()),
        },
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

