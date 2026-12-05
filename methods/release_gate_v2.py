"""Software reference gate joining v2 challenge, coverage, receipt, and commit.

The caller supplies signer evidence received through an authenticated endpoint;
this Python model cannot attest to physical HSM origin or channel non-delegation.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Any

from cryptography.hazmat.primitives.asymmetric import rsa

from .dnssec_challenge import ChallengeRRSIG, dnskey_fingerprint, verify_challenge_rrsig
from .release_transaction import ReleaseStore
from .verifiable_release_v2 import (
    AttestationAuthorization,
    canonical_json,
    witness_leaf,
    verify_assigned_witnesses,
    verify_receipt,
)


@dataclass(frozen=True)
class SignerEvidence:
    authorization: AttestationAuthorization
    receipt: dict[str, Any]
    challenges: dict[str, ChallengeRRSIG]
    nonce: bytes
    witnesses: dict[str, bytes]


def assignment_hash(assigned: dict[str, rsa.RSAPublicKey]) -> str:
    entries = [(name, dnskey_fingerprint(key)) for name, key in sorted(assigned.items())]
    return hashlib.sha256(canonical_json(entries)).hexdigest()


def projection_hash(assignments: dict[str, dict[str, rsa.RSAPublicKey]]) -> str:
    keys = sorted({dnskey_fingerprint(key) for assigned in assignments.values() for key in assigned.values()})
    return hashlib.sha256(canonical_json(keys)).hexdigest()


def witness_root(rrsets: dict[str, bytes], witnesses: dict[str, bytes]) -> str:
    transcript = hashlib.sha256()
    for name in sorted(witnesses):
        if name not in rrsets:
            continue
        leaf = witness_leaf(name, rrsets[name], witnesses[name])
        transcript.update(len(leaf).to_bytes(8, "big"))
        transcript.update(leaf)
    return transcript.hexdigest()


def verify_bundle(
    *,
    candidate: dict[str, Any],
    rrsets: dict[str, bytes],
    assignments: dict[str, dict[str, rsa.RSAPublicKey]],
    evidence: dict[str, SignerEvidence],
    authority_public: rsa.RSAPublicKey,
    now: int,
) -> list[str]:
    errors: list[str] = []
    expected_signers = set(assignments)
    content_hash = hashlib.sha256(b"|".join(rrsets[name] for name in sorted(rrsets))).hexdigest()
    if candidate.get("content_hash") != content_hash:
        errors.append("candidate content-hash mismatch")
    if candidate.get("projection_hash") != projection_hash(assignments):
        errors.append("candidate projection-hash mismatch")
    if not isinstance(candidate.get("epoch"), int) or candidate["epoch"] < 0:
        errors.append("invalid epoch")
    if not isinstance(candidate.get("zone"), str) or not candidate["zone"].endswith("."):
        errors.append("invalid zone")
    if candidate.get("model") not in ("R", "I"):
        errors.append("unsupported signer model")
    if candidate.get("model") == "R" and assignments:
        views = [set(dnskey_fingerprint(key) for key in assigned.values()) for assigned in assignments.values()]
        if any(view != views[0] for view in views[1:]):
            errors.append("replication-model assignment mismatch")
    if candidate.get("model") == "I":
        seen: set[str] = set()
        for signer in sorted(assignments):
            fingerprints = {dnskey_fingerprint(key) for key in assignments[signer].values()}
            if seen & fingerprints:
                errors.append(f"{signer}: independent-model key overlap")
            seen.update(fingerprints)
    if any(not assigned for assigned in assignments.values()):
        errors.append("empty signer assignment")
    if any(set(assigned) != set(rrsets) for assigned in assignments.values()):
        errors.append("incomplete signer RRset assignment")
    if set(evidence) != expected_signers:
        errors.append("signer-set mismatch")
    coverage = verify_assigned_witnesses(
        assignments=assignments,
        rrsets=rrsets,
        witnesses={signer: item.witnesses for signer, item in evidence.items()},
    )
    for signer, signer_errors in coverage.items():
        errors.extend(f"{signer}: {message}" for message in signer_errors)
    for signer in sorted(expected_signers & set(evidence)):
        item = evidence[signer]
        assigned_keys = {
            dnskey_fingerprint(key): key for key in assignments[signer].values()
        }
        if set(item.challenges) != set(assigned_keys):
            errors.append(f"{signer}: challenge-key coverage mismatch")
        for fingerprint, key in assigned_keys.items():
            challenge = item.challenges.get(fingerprint)
            if challenge is None or not verify_challenge_rrsig(
                key, challenge, zone=str(candidate["zone"]),
                epoch=int(candidate["epoch"]), nonce=item.nonce, now=now,
            ):
                errors.append(f"{signer}: invalid fresh challenge for {fingerprint}")
        computed_assignment_hash = assignment_hash(assignments[signer])
        computed_witness_root = witness_root(rrsets, item.witnesses)
        if candidate.get("assignment_hashes", {}).get(signer) != computed_assignment_hash:
            errors.append(f"{signer}: assignment-hash mismatch")
        if candidate.get("witness_roots", {}).get(signer) != computed_witness_root:
            errors.append(f"{signer}: witness-root mismatch")
        expected = {
            "signer": signer,
            "zone": candidate["zone"],
            "epoch": candidate["epoch"],
            "model": candidate["model"],
            "projection_hash": candidate["projection_hash"],
            "content_hash": candidate["content_hash"],
            "nonce": item.nonce.hex(),
            "assignment_hash": candidate["assignment_hashes"][signer],
            "witness_root": candidate["witness_roots"][signer],
            "witness_count": len(assignments[signer]),
            "authorization_key_id": item.authorization.attestation_key_id,
        }
        errors.extend(f"{signer}: {message}" for message in verify_receipt(
            item.receipt, item.authorization, authority_public, expected=expected,
        ))
    return errors


def publish_verified(
    store: ReleaseStore,
    *,
    candidate: dict[str, Any],
    rrsets: dict[str, bytes],
    assignments: dict[str, dict[str, rsa.RSAPublicKey]],
    evidence: dict[str, SignerEvidence],
    authority_public: rsa.RSAPublicKey,
    now: int,
) -> dict[str, Any]:
    return store.publish(candidate, verify_candidate=lambda artifact: not verify_bundle(
        candidate=artifact, rrsets=rrsets, assignments=assignments,
        evidence=evidence,
        authority_public=authority_public, now=now,
    ))
