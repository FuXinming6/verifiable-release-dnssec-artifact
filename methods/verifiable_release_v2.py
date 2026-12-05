"""Verifiable Release v2 protocol core.

This module deliberately separates DNSSEC signing keys from the release
control plane.  DNSSEC keys produce only standard RRSIG capability witnesses.
A distinct release authority authorizes purpose-limited attestation keys, and
those attestation keys sign epoch receipts.  The implementation uses ordinary
RSA keys as a software reference model.  A production adapter can replace the
signing functions with PKCS#11 or an organizational PKI without changing the
payloads or verification rules.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def public_key_der(key: rsa.RSAPublicKey) -> bytes:
    return key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def key_id(key: rsa.RSAPublicKey) -> str:
    return sha256_hex(public_key_der(key))


def sign(key: rsa.RSAPrivateKey, payload: bytes) -> bytes:
    return key.sign(payload, padding.PKCS1v15(), hashes.SHA256())


def verify(key: rsa.RSAPublicKey, signature: bytes, payload: bytes) -> bool:
    try:
        key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


@dataclass(frozen=True)
class AttestationAuthorization:
    signer: str
    zone: str
    purpose: str
    valid_from_epoch: int
    valid_until_epoch: int
    attestation_key_id: str
    attestation_public_key_der_b64: str
    authority_key_id: str
    authority_signature_b64: str

    def unsigned_payload(self) -> bytes:
        return canonical_json({
            "signer": self.signer,
            "zone": self.zone,
            "purpose": self.purpose,
            "valid_from_epoch": self.valid_from_epoch,
            "valid_until_epoch": self.valid_until_epoch,
            "attestation_key_id": self.attestation_key_id,
            "attestation_public_key_der_b64": self.attestation_public_key_der_b64,
            "authority_key_id": self.authority_key_id,
        })


def authorize_attestation_key(
    *,
    signer: str,
    zone: str,
    authority_private: rsa.RSAPrivateKey,
    attestation_public: rsa.RSAPublicKey,
    valid_from_epoch: int,
    valid_until_epoch: int,
) -> AttestationAuthorization:
    unsigned = {
        "signer": signer,
        "zone": zone,
        "purpose": "dnssec-verifiable-release-v2",
        "valid_from_epoch": valid_from_epoch,
        "valid_until_epoch": valid_until_epoch,
        "attestation_key_id": key_id(attestation_public),
        "attestation_public_key_der_b64": base64.b64encode(
            public_key_der(attestation_public)
        ).decode(),
        "authority_key_id": key_id(authority_private.public_key()),
    }
    signature = sign(authority_private, canonical_json(unsigned))
    return AttestationAuthorization(
        **unsigned,
        authority_signature_b64=base64.b64encode(signature).decode(),
    )


def verify_authorization(
    authorization: AttestationAuthorization,
    authority_public: rsa.RSAPublicKey,
    *,
    signer: str,
    zone: str,
    epoch: int,
) -> bool:
    if authorization.purpose != "dnssec-verifiable-release-v2":
        return False
    if authorization.signer != signer or authorization.zone != zone:
        return False
    if not authorization.valid_from_epoch <= epoch <= authorization.valid_until_epoch:
        return False
    if authorization.authority_key_id != key_id(authority_public):
        return False
    att_der = base64.b64decode(authorization.attestation_public_key_der_b64)
    att_public = serialization.load_der_public_key(att_der)
    if not isinstance(att_public, rsa.RSAPublicKey):
        return False
    if authorization.attestation_key_id != key_id(att_public):
        return False
    return verify(
        authority_public,
        base64.b64decode(authorization.authority_signature_b64),
        authorization.unsigned_payload(),
    )


def witness_leaf(rrset_id: str, rrset_payload: bytes, signature: bytes) -> bytes:
    return canonical_json({
        "rrset_id": rrset_id,
        "payload_sha256": sha256_hex(rrset_payload),
        "signature_b64": base64.b64encode(signature).decode(),
    })


def merkle_root(leaves: Iterable[bytes]) -> str:
    level = sorted(hashlib.sha256(leaf).digest() for leaf in leaves)
    if not level:
        return hashlib.sha256(b"").hexdigest()
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [
            hashlib.sha256(left + right).digest()
            for left, right in zip(level[::2], level[1::2])
        ]
    return level[0].hex()


def receipt_payload(receipt: dict[str, Any]) -> bytes:
    fields = {
        name: receipt[name]
        for name in (
            "signer",
            "zone",
            "epoch",
            "model",
            "projection_hash",
            "content_hash",
            "nonce",
            "assignment_hash",
            "witness_root",
            "witness_count",
            "authorization_key_id",
        )
    }
    return canonical_json(fields)


def make_receipt(
    *,
    signer: str,
    zone: str,
    epoch: int,
    model: str,
    projection_hash: str,
    content_hash: str,
    nonce: str,
    assignment_hash: str,
    witness_root_value: str,
    witness_count: int,
    authorization: AttestationAuthorization,
    attestation_private: rsa.RSAPrivateKey,
) -> dict[str, Any]:
    receipt = {
        "signer": signer,
        "zone": zone,
        "epoch": epoch,
        "model": model,
        "projection_hash": projection_hash,
        "content_hash": content_hash,
        "nonce": nonce,
        "assignment_hash": assignment_hash,
        "witness_root": witness_root_value,
        "witness_count": witness_count,
        "authorization_key_id": authorization.attestation_key_id,
    }
    receipt["signature_b64"] = base64.b64encode(
        sign(attestation_private, receipt_payload(receipt))
    ).decode()
    return receipt


def verify_receipt(
    receipt: dict[str, Any],
    authorization: AttestationAuthorization,
    authority_public: rsa.RSAPublicKey,
    *,
    expected: dict[str, Any],
) -> list[str]:
    errors: list[str] = []
    epoch = int(receipt.get("epoch", -1))
    if not verify_authorization(
        authorization,
        authority_public,
        signer=str(receipt.get("signer")),
        zone=str(receipt.get("zone")),
        epoch=epoch,
    ):
        errors.append("invalid or out-of-scope attestation authorization")
    for name, value in expected.items():
        if receipt.get(name) != value:
            errors.append(f"{name} mismatch")
    try:
        att_der = base64.b64decode(authorization.attestation_public_key_der_b64)
        att_public = serialization.load_der_public_key(att_der)
        signature = base64.b64decode(receipt["signature_b64"])
        if not isinstance(att_public, rsa.RSAPublicKey) or not verify(
            att_public, signature, receipt_payload(receipt)
        ):
            errors.append("invalid attestation signature")
    except Exception:
        errors.append("malformed attestation receipt")
    return errors


def verify_assigned_witnesses(
    *,
    assignments: dict[str, dict[str, rsa.RSAPublicKey]],
    rrsets: dict[str, bytes],
    witnesses: dict[str, dict[str, bytes]],
) -> dict[str, list[str]]:
    """Require one valid assigned-key witness for every assigned RRset.

    This deliberately does not apply merged any-valid-signature semantics.
    The caller supplies witnesses obtained over authenticated signer channels;
    this function cannot itself establish physical-HSM attribution.
    """
    errors: dict[str, list[str]] = {}
    for signer, assigned in assignments.items():
        signer_errors: list[str] = []
        signer_witnesses = witnesses.get(signer, {})
        for rrset_id, assigned_key in assigned.items():
            if rrset_id not in rrsets:
                signer_errors.append(f"missing RRset {rrset_id}")
            elif rrset_id not in signer_witnesses:
                signer_errors.append(f"missing witness {rrset_id}")
            elif not verify(assigned_key, signer_witnesses[rrset_id], rrsets[rrset_id]):
                signer_errors.append(f"invalid assigned-key witness {rrset_id}")
        errors[signer] = signer_errors
    return errors


def generate_rsa_private() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def atomic_write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    with temp.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, indent=2, sort_keys=True)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temp, path)


def authorization_as_dict(value: AttestationAuthorization) -> dict[str, Any]:
    return asdict(value)

