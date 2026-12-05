#!/usr/bin/env python3
"""Bind software release receipts to real OpenDNSSEC-signed zone artifacts."""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import struct
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

import dns.dnssec
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import dns.zone


SCRIPT_DIR = Path(__file__).resolve().parent
LAB_DIR = SCRIPT_DIR.parent
REFERENCE = LAB_DIR / "source_bundle" / "DNSSEC_Paper_Handoff_20261013" / "code" / "v2_reference"
sys.path.insert(0, str(REFERENCE))

from idempotent_release_adapter import publish_idempotently  # noqa: E402
from methods.release_transaction import ReleaseStore, artifact_id  # noqa: E402
from methods.verifiable_release_v2 import (  # noqa: E402
    authorize_attestation_key,
    canonical_json,
    generate_rsa_private,
    make_receipt,
    merkle_root,
    public_key_der,
    verify_receipt,
    witness_leaf,
)
from dnssec_key_challenges import (  # noqa: E402
    assigned_key_tags,
    bind_proofs_into_witnesses,
    create_challenges,
    verify_challenges,
    unique_dnskeys_by_tag,
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def ds_rdata(text: str) -> str:
    fields = text.split()
    try:
        index = fields.index("DS")
    except ValueError as exc:
        raise ValueError(f"not a DS record: {text}") from exc
    if len(fields) < index + 5:
        raise ValueError(f"incomplete DS record: {text}")
    return " ".join(fields[index + 1 : index + 5]).upper()


def verify_zone(path: Path, origin: str) -> str:
    result = subprocess.run(
        ["dnssec-verify", "-q", "-o", origin, str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"dnssec-verify failed for {path}: {result.stderr.strip()}")
    return "dnssec-verify passed"


def zone_signature_proof(
    zone_bytes: bytes,
    signer: str,
    origin_text: str,
    assigned_key_tags: list[int],
    *,
    allow_shared_projection: bool = False,
) -> dict:
    """Cryptographically verify each assigned native RRset under a candidate DNSKEY."""
    origin = dns.name.from_text(origin_text)
    zone = dns.zone.from_text(zone_bytes.decode("utf-8"), origin=origin, relativize=False)
    dnskeys = zone.get_rdataset(origin, dns.rdatatype.DNSKEY)
    if dnskeys is None:
        raise ValueError(f"signer-{signer} artifact has no DNSKEY RRset at {origin}")
    assigned = [int(tag) for tag in assigned_key_tags]
    if len(assigned) != len(set(assigned)):
        raise ValueError(f"signer-{signer} has ambiguous or duplicate DNSSEC key assignments")
    allowed = set(assigned)
    keys_by_tag = unique_dnskeys_by_tag(dnskeys)
    if not allowed or (not allowed.issubset(keys_by_tag) if allow_shared_projection else allowed != set(keys_by_tag)):
        raise ValueError(
            f"signer-{signer} assigned DNSKEY tags differ from the candidate artifact: "
            f"assigned={sorted(allowed)}, published={sorted(keys_by_tag)}"
        )
    signatures = {}
    for signature_owner, rdataset in zone.iterate_rdatasets():
        if rdataset.rdtype == dns.rdatatype.RRSIG:
            signatures[(signature_owner, int(rdataset.covers))] = rdataset
    if not signatures:
        raise ValueError(f"signer-{signer} artifact contains no RRSIG records")

    def canonical_rrset_payload(owner, rdataset) -> bytes:
        payload = bytearray(owner.canonicalize().to_wire())
        rdata_wire = sorted(row.to_wire(origin=origin, canonicalize=True) for row in rdataset)
        for wire in rdata_wire:
            payload.extend(struct.pack("!HHIH", rdataset.rdtype, rdataset.rdclass, rdataset.ttl, len(wire)))
            payload.extend(wire)
        return bytes(payload)

    covered = []
    leaves = []
    signature_count = 0
    for owner, rdataset in zone.iterate_rdatasets():
        if rdataset.rdtype == dns.rdatatype.RRSIG:
            continue
        group_name = f"{owner.to_text().lower()}/{dns.rdatatype.to_text(rdataset.rdtype)}"
        rrsigset = signatures.get((owner, int(rdataset.rdtype)))
        group_sigs = list(rrsigset) if rrsigset is not None else []
        expected_flag = 257 if rdataset.rdtype == dns.rdatatype.DNSKEY else 256
        valid = []
        errors = []
        data_rrset = dns.rrset.from_rdata(owner, rdataset.ttl, *list(rdataset))
        for sig in group_sigs:
            tag = int(sig.key_tag)
            key = keys_by_tag.get(tag)
            if tag not in allowed or key is None or int(key.flags) != expected_flag:
                continue
            sigset = dns.rrset.from_rdata(owner, rrsigset.ttl, sig)
            keyset = dns.rrset.from_rdata(origin, dnskeys.ttl, key)
            try:
                dns.dnssec.validate(data_rrset, sigset, {origin: keyset}, origin=origin)
                valid.append((sig, key, tag))
            except Exception as exc:
                errors.append(f"keytag {tag}: {type(exc).__name__}: {exc}")
        if not valid:
            raise ValueError(
                f"signer-{signer} RRset {group_name} lacks a valid assigned signature "
                f"({'; '.join(errors)})"
            )
        # One valid signature proves coverage; the artifact digest commits every
        # additional signature and record in the exact candidate zone file.
        sig, key, tag = sorted(valid, key=lambda row: row[2])[0]
        payload = canonical_rrset_payload(owner, rdataset)
        sig_wire = sig.to_wire(origin=origin, canonicalize=True)
        leaves.append(witness_leaf(f"{signer}/{group_name}", payload, sig_wire))
        covered.append({
            "rrset": group_name,
            "key_tag": tag,
            "key_flags": int(key.flags),
            "algorithm": int(sig.algorithm),
            "signature_sha256": sha256(sig_wire),
        })
        signature_count += len(group_sigs)
    if not covered:
        raise ValueError(f"signer-{signer} has no verifiable RRsets")
    manifest = {"verified_rrsets": covered}
    return {
        "rrsig_manifest_sha256": sha256(canonical_json(manifest)),
        "witness_root": merkle_root(leaves),
        "witness_count": len(covered),
        "rrsig_record_count": signature_count,
        "verified_rrsets": covered,
    }


class Pkcs11RsaPrivateKey:
    """Small signer adapter that keeps the RSA private key inside SoftHSM."""

    def __init__(self, signer: str, pin: str, object_id: str, label: str):
        self.signer = signer
        self.pin = pin
        self.object_id = object_id
        self.label = label
        self.token_label = f"VR-JISA-{signer}"
        self.module = "/usr/lib/softhsm/libsofthsm2.so"

    def sign(self, payload: bytes, _padding, _algorithm) -> bytes:
        with tempfile.TemporaryDirectory(prefix="vr-pkcs11-sign-") as temp:
            input_path = Path(temp) / "payload.bin"
            signature_path = Path(temp) / "signature.bin"
            input_path.write_bytes(payload)
            env = dict(os.environ)
            env["SOFTHSM2_CONF"] = str(LAB_DIR / "config" / "softhsm2.conf")
            command = [
                "/usr/bin/pkcs11-tool",
                "--module", self.module,
                "--token-label", self.token_label,
                "--login", "--pin", self.pin,
                "--sign", "--mechanism", "SHA256-RSA-PKCS",
                "--id", self.object_id,
                "--input-file", str(input_path),
                "--output-file", str(signature_path),
            ]
            result = subprocess.run(command, capture_output=True, text=True, env=env, check=False)
            if result.returncode != 0 or not signature_path.is_file():
                raise RuntimeError(
                    f"SoftHSM signing failed for signer-{self.signer}: {result.stderr.strip()}"
                )
            signature = signature_path.read_bytes()
            if len(signature) != 256:
                raise RuntimeError(f"Unexpected RSA-2048 signature size for signer-{self.signer}")
            return signature


def ensure_softhsm_receipt_key(signer: str, pin: str):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    object_id = {
        "A": "56524A4953412D524350542D413031",
        "B": "56524A4953412D524350542D423031",
    }[signer]
    label = f"VR-JISA-RCPT-{signer}-01"
    token_label = f"VR-JISA-{signer}"
    env = dict(os.environ)
    env["SOFTHSM2_CONF"] = str(LAB_DIR / "config" / "softhsm2.conf")
    common = [
        "/usr/bin/pkcs11-tool",
        "--module", "/usr/lib/softhsm/libsofthsm2.so",
        "--token-label", token_label,
        "--login", "--pin", pin,
    ]
    with tempfile.TemporaryDirectory(prefix="vr-pkcs11-key-") as temp:
        public_path = Path(temp) / "receipt-public.der"
        read_command = common + ["--read-object", "--type", "pubkey", "--id", object_id, "--output-file", str(public_path)]
        read_result = subprocess.run(read_command, capture_output=True, text=True, env=env, check=False)
        created = False
        if read_result.returncode != 0 or not public_path.is_file() or public_path.stat().st_size == 0:
            public_path.unlink(missing_ok=True)
            generate_command = common + [
                "--keypairgen", "--key-type", "rsa:2048",
                "--id", object_id, "--label", label,
                "--usage-sign", "--private", "--sensitive",
            ]
            generated = subprocess.run(generate_command, capture_output=True, text=True, env=env, check=False)
            if generated.returncode != 0:
                raise RuntimeError(
                    f"SoftHSM receipt key generation failed for signer-{signer}: {generated.stderr.strip()}"
                )
            created = True
            read_result = subprocess.run(read_command, capture_output=True, text=True, env=env, check=False)
        if read_result.returncode != 0 or not public_path.is_file() or public_path.stat().st_size == 0:
            raise RuntimeError(
                f"Could not read SoftHSM public key for signer-{signer}: {read_result.stderr.strip()}"
            )
        public_key = serialization.load_der_public_key(public_path.read_bytes())
        if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size != 2048:
            raise RuntimeError(f"SoftHSM receipt public key has an unexpected type or size for signer-{signer}")
        listing = subprocess.run(
            common + ["--list-objects", "--type", "privkey", "--id", object_id],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        if listing.returncode != 0 or "sensitive" not in listing.stdout.lower() or "never extractable" not in listing.stdout.lower():
            raise RuntimeError(f"SoftHSM receipt key is not confirmed sensitive and non-extractable for signer-{signer}")
    private_adapter = Pkcs11RsaPrivateKey(signer, pin, object_id, label)
    metadata = {
        "mode": "softhsm_pkcs11",
        "token_label": token_label,
        "key_label": label,
        "key_id_hex": object_id,
        "key_bits": 2048,
        "private_object_sensitive": True,
        "private_object_never_extractable": True,
        "generated_in_this_run": created,
        "sign_mechanism": "SHA256-RSA-PKCS",
    }
    return private_adapter, public_key, metadata


def validate_dual_stage(
    run_dir: Path,
    signer_ds: dict[str, str],
    source_dir: Path | None = None,
) -> dict:
    stage_root = source_dir if source_dir is not None else run_dir / "multisigner"
    stage_dir = stage_root / "stages" / "dual"
    parent_path = stage_dir / "lab.test.zone"
    parent = load_json(stage_dir / "parent_stage.json")
    smoke = load_json(stage_dir / "stage_smoke.json")
    parent_validation = verify_zone(parent_path, "lab.test")
    if parent["stage"] != "dual" or parent["parent_dnssec"] != "dnssec-verify passed":
        raise ValueError("saved parent evidence is not a verified dual-DS stage")
    published = {ds_rdata(record) for record in parent["published_child_ds_records"]}
    if published != {signer_ds["A"], signer_ds["B"]}:
        raise ValueError("dual parent DS set does not match the two independent signer KSKs")
    parent_zone = dns.zone.from_file(str(parent_path), origin="lab.test.", relativize=False)
    parent_ds = parent_zone.get_rdataset(dns.name.from_text("ms.lab.test."), dns.rdatatype.DS)
    actual_ds = {str(record).upper() for record in parent_ds} if parent_ds else set()
    if actual_ds != published or parent.get("parent_zone_sha256") != sha256(parent_path.read_bytes()):
        raise ValueError("signed parent zone does not match its DS metadata and digest")
    if parent["published_ds_count"] != 2:
        raise ValueError("dual parent evidence must contain exactly two DS records")
    for signer in ("A", "B"):
        observed = smoke["results"][signer]
        if not (
            observed["child_query"]["rcode"] == "NOERROR"
            and observed["child_query"]["ad_flag"] is True
            and observed["parent_ds_query"]["ad_flag"] is True
        ):
            raise ValueError(f"dual-stage live resolver evidence for signer-{signer} is not valid")
        ds_records = {ds_rdata(record) for record in observed["parent_ds_query"]["ds_records"]}
        if ds_records != published:
            raise ValueError(f"dual-stage resolver did not observe both DS records for signer-{signer}")
    return {
        "stage": "dual",
        "parent_dnssec_verify": parent_validation,
        "parent_zone_sha256": sha256(parent_path.read_bytes()),
        "published_ds": sorted(published),
        "live_resolver_validation": {"A": "NOERROR+AD", "B": "NOERROR+AD"},
    }


def build_candidate(
    *,
    artifacts: dict[str, bytes],
    artifact_proofs: dict[str, dict],
    signer_ds: dict[str, str],
    stage_evidence: dict,
    nonces: dict[str, str],
    key_assignments: dict[str, list[int]],
    key_challenge_nonces: dict[str, dict[str, str]],
    dnskey_challenge_required: bool,
    epoch: int,
) -> dict:
    artifact_hashes = {name: sha256(data) for name, data in sorted(artifacts.items())}
    assignment_hashes = {
        name: sha256(canonical_json({
            "signer": name,
            "ds_rdata": signer_ds[name],
            "dnskey_key_tags": key_assignments[name],
        }))
        for name in sorted(signer_ds)
    }
    projection_hash = sha256(canonical_json(stage_evidence["published_ds"]))
    content_manifest = {
        "zone": "ms.lab.test.",
        "epoch": epoch,
        "model": "I",
        "ds_stage": "dual",
        "parent_zone_sha256": stage_evidence["parent_zone_sha256"],
        "signer_artifact_sha256": artifact_hashes,
        "signer_ds": signer_ds,
        "challenge_nonces": nonces,
        "key_assignments": key_assignments,
        "key_challenge_nonces": key_challenge_nonces,
        "dnskey_challenge_required": dnskey_challenge_required,
    }
    content_hash = sha256(canonical_json(content_manifest))
    candidate = {
        **content_manifest,
        "projection_hash": projection_hash,
        "content_hash": content_hash,
        "assignment_hashes": assignment_hashes,
        "zone_rrsig_roots": {name: artifact_proofs[name]["witness_root"] for name in sorted(artifact_proofs)},
        "zone_rrsig_counts": {name: artifact_proofs[name]["witness_count"] for name in sorted(artifact_proofs)},
        "witness_roots": {name: artifact_proofs[name]["witness_root"] for name in sorted(artifact_proofs)},
        "witness_counts": {name: artifact_proofs[name]["witness_count"] for name in sorted(artifact_proofs)},
        "rrsig_manifest_sha256": {
            name: artifact_proofs[name]["rrsig_manifest_sha256"] for name in sorted(artifact_proofs)
        },
    }
    return candidate


def make_receipts(candidate: dict, receipt_key_mode: str) -> tuple[dict, str, dict]:
    authority_private = generate_rsa_private()
    public_receipts = {}
    key_metadata = {}
    if receipt_key_mode == "softhsm_processes":
        # The controller creates the authorization. Each signer process gets only
        # its own PIN and signs only its own authorized receipt.
        from cryptography.hazmat.primitives import serialization

        with tempfile.TemporaryDirectory(prefix="vr-receipt-workers-") as temp_name:
            temp = Path(temp_name)
            prepared = {}
            for signer in ("A", "B"):
                prepared[signer] = run_signer_worker(
                    signer, "prepare", {"signer": signer}, temp
                )
                public_der = base64.b64decode(
                    prepared[signer]["attestation_public_key_der_b64"]
                )
                attestation_public = serialization.load_der_public_key(public_der)
                authorization = authorize_attestation_key(
                    signer=signer,
                    zone=candidate["zone"],
                    authority_private=authority_private,
                    attestation_public=attestation_public,
                    valid_from_epoch=1,
                    valid_until_epoch=10,
                )
                request = {
                    "signer": signer,
                    "candidate": candidate,
                    "authorization": asdict(authorization),
                    "authority_public_key_der_b64": base64.b64encode(
                        public_key_der(authority_private.public_key())
                    ).decode(),
                    "expected_attestation_key_id": authorization.attestation_key_id,
                }
                signed = run_signer_worker(signer, "issue", request, temp)
                public_receipts[signer] = {
                    "authorization": asdict(authorization),
                    "receipt": signed["receipt"],
                }
                key_metadata[signer] = {
                    **prepared[signer]["key_metadata"],
                    "worker_processes": {
                        "public_key_preparation_pid": prepared[signer]["worker_pid"],
                        "receipt_signing_pid": signed["worker_pid"],
                    },
                    "pin_delivery": "signer-specific environment variable to child; same host and OS identity",
                }
    else:
        for signer in ("A", "B"):
            if receipt_key_mode == "softhsm":
                pin = os.environ.get(f"VR_JISA_RECEIPT_PIN_{signer}")
                if not pin:
                    raise RuntimeError(f"missing local SoftHSM PIN for signer-{signer}")
                attestation_private, attestation_public, key_metadata[signer] = ensure_softhsm_receipt_key(signer, pin)
            else:
                attestation_private = generate_rsa_private()
                attestation_public = attestation_private.public_key()
                key_metadata[signer] = {"mode": "software_generated_rsa"}
            authorization = authorize_attestation_key(
                signer=signer,
                zone=candidate["zone"],
                authority_private=authority_private,
                attestation_public=attestation_public,
                valid_from_epoch=1,
                valid_until_epoch=10,
            )
            nonce = candidate["challenge_nonces"][signer]
            receipt = make_receipt(
                signer=signer,
                zone=candidate["zone"],
                epoch=candidate["epoch"],
                model=candidate["model"],
                projection_hash=candidate["projection_hash"],
                content_hash=candidate["content_hash"],
                nonce=nonce,
                assignment_hash=candidate["assignment_hashes"][signer],
                witness_root_value=candidate["witness_roots"][signer],
                witness_count=candidate["witness_counts"][signer],
                authorization=authorization,
                attestation_private=attestation_private,
            )
            public_receipts[signer] = {
                "authorization": asdict(authorization),
                "receipt": receipt,
            }
    authority_public = base64.b64encode(public_key_der(authority_private.public_key())).decode()
    return public_receipts, authority_public, key_metadata


def run_signer_worker(signer: str, phase: str, request: dict, temp: Path) -> dict:
    pin = os.environ.get(f"VR_JISA_RECEIPT_PIN_{signer}")
    if not pin:
        raise RuntimeError(f"missing local SoftHSM PIN for signer-{signer}")
    request_path = temp / f"{signer}-{phase}-request.json"
    response_path = temp / f"{signer}-{phase}-response.json"
    request_path.write_text(json.dumps(request), encoding="utf-8")
    env = dict(os.environ)
    for name in (
        "VR_JISA_RECEIPT_PIN",
        "VR_JISA_RECEIPT_PIN_A",
        "VR_JISA_RECEIPT_PIN_B",
        "PIN_A",
        "PIN_B",
    ):
        env.pop(name, None)
    env["VR_JISA_RECEIPT_PIN"] = pin
    env["SOFTHSM2_CONF"] = str(LAB_DIR / "config" / "softhsm2.conf")
    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_DIR / "issue_softhsm_receipt.py"),
            "--signer", signer,
            "--phase", phase,
            "--request", str(request_path),
            "--response", str(response_path),
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    if result.returncode != 0 or not response_path.is_file():
        raise RuntimeError(
            f"signer-{signer} {phase} worker failed (exit {result.returncode}); "
            "child output is suppressed to keep local credentials out of logs"
        )
    response = load_json(response_path)
    if response.get("signer") != signer or response.get("phase") != phase:
        raise RuntimeError(f"signer-{signer} {phase} worker returned mismatched identity")
    return response


def check_candidate(
    candidate: dict,
    receipts: dict,
    authority_public,
    *,
    artifacts: dict[str, bytes],
    require_dnskey_challenges: bool = False,
    proof_verifier=None,
) -> list[str]:
    if proof_verifier is None:
        proof_verifier = zone_signature_proof
    errors = []
    required = {"A", "B"}
    manifest_fields = ("zone", "epoch", "model", "ds_stage", "parent_zone_sha256",
        "signer_artifact_sha256", "signer_ds", "challenge_nonces", "key_assignments",
        "key_challenge_nonces", "dnskey_challenge_required")
    try:
        manifest = {field: candidate[field] for field in manifest_fields}
        if candidate.get("content_hash") != sha256(canonical_json(manifest)):
            errors.append("candidate content manifest hash mismatch")
        ds_values = [candidate["signer_ds"][s] for s in sorted(required)]
        if candidate.get("projection_hash") != sha256(canonical_json(sorted(ds_values))):
            errors.append("candidate DS projection hash mismatch")
        for signer in sorted(required):
            assignment = {"signer": signer, "ds_rdata": candidate["signer_ds"][signer],
                          "dnskey_key_tags": candidate["key_assignments"][signer]}
            if candidate.get("assignment_hashes", {}).get(signer) != sha256(canonical_json(assignment)):
                errors.append(f"{signer}: assignment hash mismatch")
    except (KeyError, TypeError, ValueError) as exc:
        errors.append(f"invalid candidate content manifest: {exc}")
    if set(receipts) != required:
        errors.append("required signer receipt set mismatch")
    if candidate.get("ds_stage") != "dual":
        errors.append("candidate DS stage mismatch")
    actual_hashes = {name: sha256(data) for name, data in sorted(artifacts.items())}
    if candidate.get("signer_artifact_sha256") != actual_hashes:
        errors.append("signed zone artifact digest mismatch")
    for signer in sorted(required):
        try:
            origin = dns.name.from_text(candidate["zone"])
            parsed = dns.zone.from_text(artifacts[signer].decode("utf-8"), origin=origin, relativize=False)
            keyset = parsed.get_rdataset(origin, dns.rdatatype.DNSKEY)
            ksk_ds = {str(dns.dnssec.make_ds(origin, key, "SHA256")).upper()
                      for key in (keyset or []) if int(key.flags) == 257}
            if candidate.get("signer_ds", {}).get(signer) not in ksk_ds:
                errors.append(f"{signer}: candidate DS does not match a KSK in its zone")
            recomputed = proof_verifier(
                artifacts[signer], signer, candidate["zone"],
                candidate.get("key_assignments", {}).get(signer, []),
            )
            if candidate.get("zone_rrsig_roots", {}).get(signer) != recomputed["witness_root"]:
                errors.append(f"{signer}: per-RRset RRSIG witness root mismatch")
            if candidate.get("zone_rrsig_counts", {}).get(signer) != recomputed["witness_count"]:
                errors.append(f"{signer}: per-RRset RRSIG witness count mismatch")
            if candidate.get("rrsig_manifest_sha256", {}).get(signer) != recomputed["rrsig_manifest_sha256"]:
                errors.append(f"{signer}: per-RRset RRSIG manifest mismatch")
            expected_receipt_count = recomputed["witness_count"] + len(
                candidate.get("dnskey_challenge_proofs", {}).get(signer, [])
            )
            if candidate.get("witness_counts", {}).get(signer) != expected_receipt_count:
                errors.append(f"{signer}: receipt witness count does not include all RRsets and challenges")
            if not candidate.get("dnskey_challenge_required") and candidate.get("witness_roots", {}).get(signer) != recomputed["witness_root"]:
                errors.append(f"{signer}: receipt witness root is not the per-RRset root")
        except Exception as exc:
            errors.append(f"{signer}: per-RRset RRSIG verification failed: {type(exc).__name__}: {exc}")
    nonces = []
    for signer in sorted(required & set(receipts)):
        item = receipts[signer]
        authorization = item["authorization"]
        receipt = item["receipt"]
        nonce = receipt.get("nonce")
        expected_nonce = candidate.get("challenge_nonces", {}).get(signer)
        if not isinstance(nonce, str) or len(nonce) != 64:
            errors.append(f"{signer}: malformed receipt nonce")
        else:
            nonces.append(nonce)
        if nonce != expected_nonce:
            errors.append(f"{signer}: challenge nonce mismatch")
        expected = {
            "signer": signer,
            "zone": candidate["zone"],
            "epoch": candidate["epoch"],
            "model": candidate["model"],
            "projection_hash": candidate["projection_hash"],
            "content_hash": candidate["content_hash"],
            "nonce": nonce,
            "assignment_hash": candidate["assignment_hashes"].get(signer),
            "witness_root": candidate["witness_roots"].get(signer),
            "witness_count": candidate["witness_counts"].get(signer),
            "authorization_key_id": authorization.get("attestation_key_id"),
        }
        errors.extend(
            f"{signer}: {message}"
            for message in verify_receipt(
                receipt,
                authorization_from_dict(authorization),
                authority_public,
                expected=expected,
            )
        )
    if len(nonces) != len(set(nonces)):
        errors.append("receipt nonce reuse across required signers")
    if require_dnskey_challenges:
        errors.extend(verify_challenges(candidate, artifacts))
    return errors


def authorization_from_dict(value: dict):
    from methods.verifiable_release_v2 import AttestationAuthorization

    return AttestationAuthorization(**value)


def decide(
    candidate: dict, receipts: dict, authority_public, artifacts: dict[str, bytes],
    require_dnskey_challenges: bool = False,
) -> dict:
    errors = check_candidate(
        candidate, receipts, authority_public, artifacts=artifacts,
        require_dnskey_challenges=require_dnskey_challenges,
    )
    with tempfile.TemporaryDirectory(prefix="vr-live-receipt-") as temp:
        store = ReleaseStore(Path(temp))
        store.publish({"epoch": candidate["epoch"] - 1, "zone": candidate["zone"]}, verify_candidate=lambda _: True)
        result = store.publish(candidate, verify_candidate=lambda _artifact: not errors)
        active = store.active()
        return {
            "state": result["state"],
            "active_epoch": active["epoch"] if active else None,
            "errors": errors,
        }


def run(
    run_dir: Path,
    receipt_key_mode: str,
    dnskey_challenge_mode: str = "none",
    artifact_revision: str = "",
) -> dict:
    source_dir = run_dir / "multisigner"
    # Fresh stage reruns keep signer-{A,B}/ and stages/ directly below their
    # STATE_ID directory; the first archived run used an extra multisigner/.
    if not source_dir.is_dir() and (run_dir / "signer-A").is_dir():
        source_dir = run_dir
    signing = {name: load_json(source_dir / f"signer-{name}" / "signing.json") for name in ("A", "B")}
    signer_ds = {name: ds_rdata(signing[name]["dnssec_ds_records"][0]) for name in ("A", "B")}
    artifacts = {name: (source_dir / f"signer-{name}" / "ms.lab.test").read_bytes() for name in ("A", "B")}
    if artifact_revision:
        marker = f"; vr-experiment artifact revision {artifact_revision}\n".encode("ascii")
        artifacts = {name: data + marker for name, data in artifacts.items()}
    key_assignments = assigned_key_tags(signing)
    artifact_proofs = {}
    zone_validation = {}
    for signer in ("A", "B"):
        zone_validation[signer] = verify_zone(
            source_dir / f"signer-{signer}" / "ms.lab.test", "ms.lab.test"
        )
        artifact_proofs[signer] = zone_signature_proof(
            artifacts[signer], signer, "ms.lab.test.", key_assignments[signer]
        )
    stage_evidence = validate_dual_stage(run_dir, signer_ds, source_dir)
    challenge_nonces = {name: secrets.token_hex(32) for name in ("A", "B")}
    key_challenge_nonces = {
        signer: {str(tag): secrets.token_hex(32) for tag in tags}
        for signer, tags in key_assignments.items()
    }
    candidate = build_candidate(
        artifacts=artifacts,
        artifact_proofs=artifact_proofs,
        signer_ds=signer_ds,
        stage_evidence=stage_evidence,
        nonces=challenge_nonces,
        key_assignments=key_assignments,
        key_challenge_nonces=key_challenge_nonces,
        dnskey_challenge_required=dnskey_challenge_mode == "softhsm",
        epoch=2,
    )
    if dnskey_challenge_mode == "softhsm":
        pins = {name: os.environ.get(f"VR_JISA_RECEIPT_PIN_{name}", "") for name in ("A", "B")}
        if not all(pins.values()):
            raise RuntimeError("fresh DNSKEY challenges require signer-specific SoftHSM PINs")
        candidate["dnskey_challenge_proofs"] = create_challenges(candidate, signing, artifacts, pins)
        bind_proofs_into_witnesses(candidate)
        challenge_errors = verify_challenges(candidate, artifacts)
        if challenge_errors:
            raise RuntimeError("fresh DNSKEY challenge self-verification failed: " + "; ".join(challenge_errors))
    receipts, authority_public_b64, receipt_key_metadata = make_receipts(candidate, receipt_key_mode)
    from cryptography.hazmat.primitives import serialization

    authority_public = serialization.load_der_public_key(base64.b64decode(authority_public_b64))

    scenarios = {
        "healthy_dual_signer_candidate": decide(
            candidate, receipts, authority_public, artifacts,
            require_dnskey_challenges=dnskey_challenge_mode == "softhsm",
        ),
    }
    missing = {"A": receipts["A"]}
    scenarios["missing_signer_b_receipt"] = decide(candidate, missing, authority_public, artifacts)

    tampered_artifacts = dict(artifacts)
    tampered_artifacts["A"] += b"\n; tampered after authorization\n"
    tampered_proofs = dict(artifact_proofs)
    tampered_proofs["A"] = dict(artifact_proofs["A"])
    tampered_proofs["A"]["witness_root"] = sha256(b"tampered RRSIG manifest")
    tampered_candidate = build_candidate(
        artifacts=tampered_artifacts,
        artifact_proofs=tampered_proofs,
        signer_ds=signer_ds,
        stage_evidence=stage_evidence,
        nonces=challenge_nonces,
        key_assignments=key_assignments,
        key_challenge_nonces=key_challenge_nonces,
        dnskey_challenge_required=dnskey_challenge_mode == "softhsm",
        epoch=2,
    )
    scenarios["zone_artifact_changed_after_receipt"] = decide(
        tampered_candidate, receipts, authority_public, artifacts=tampered_artifacts,
        require_dnskey_challenges=dnskey_challenge_mode == "softhsm",
    )

    next_epoch_nonces = {name: secrets.token_hex(32) for name in ("A", "B")}
    replay_candidate = build_candidate(
        artifacts=artifacts,
        artifact_proofs=artifact_proofs,
        signer_ds=signer_ds,
        stage_evidence=stage_evidence,
        nonces=next_epoch_nonces,
        key_assignments=key_assignments,
        key_challenge_nonces={
            signer: {str(tag): secrets.token_hex(32) for tag in tags}
            for signer, tags in key_assignments.items()
        },
        dnskey_challenge_required=dnskey_challenge_mode == "softhsm",
        epoch=3,
    )
    scenarios["receipt_replayed_into_next_epoch"] = decide(
        replay_candidate, receipts, authority_public, artifacts=artifacts,
        require_dnskey_challenges=dnskey_challenge_mode == "softhsm",
    )

    if dnskey_challenge_mode == "softhsm":
        missing_proof_candidate = copy.deepcopy(candidate)
        missing_proof_candidate["dnskey_challenge_proofs"]["B"].pop()
        scenarios["missing_assigned_dnskey_challenge"] = decide(
            missing_proof_candidate, receipts, authority_public, artifacts,
            require_dnskey_challenges=True,
        )
        altered_proof_candidate = copy.deepcopy(candidate)
        altered_proof_candidate["dnskey_challenge_proofs"]["B"][0]["rrsig"] = "invalid"
        scenarios["corrupted_dnskey_challenge_signature"] = decide(
            altered_proof_candidate, receipts, authority_public, artifacts,
            require_dnskey_challenges=True,
        )

    bad_signature = copy.deepcopy(receipts)
    bad_receipt = bad_signature["B"]["receipt"]
    bad_receipt["signature_b64"] = base64.b64encode(b"invalid-signature").decode()
    scenarios["receipt_signature_corrupted"] = decide(candidate, bad_signature, authority_public, artifacts)

    with tempfile.TemporaryDirectory(prefix="vr-live-replay-") as temp:
        store = ReleaseStore(Path(temp))
        store.publish({"epoch": 1, "zone": candidate["zone"]}, verify_candidate=lambda _: True)
        receipt_errors = check_candidate(
            candidate, receipts, authority_public, artifacts=artifacts,
            require_dnskey_challenges=dnskey_challenge_mode == "softhsm",
        )
        verify = lambda _artifact: not receipt_errors
        first = store.publish(candidate, verify_candidate=verify)
        replay = store.publish(candidate, verify_candidate=verify)
        active = store.active()
        tx_path = store.transactions / f"{candidate['epoch']:020d}-{artifact_id(candidate)}.json"
        journal_after_replay = json.loads(tx_path.read_text(encoding="utf-8"))["state"]
        recovery_counts = store.recover()
        journal_after_recovery = json.loads(tx_path.read_text(encoding="utf-8"))["state"]
        scenarios["same_receipt_replayed_after_commit"] = {
            "state": replay["state"],
            "active_epoch": active["epoch"] if active else None,
            "errors": [replay.get("reason", "")],
            "first_commit_state": first["state"],
            "journal_state_immediately_after_replay": journal_after_replay,
            "recovery_counts": recovery_counts,
            "journal_state_after_recovery": journal_after_recovery,
        }

    with tempfile.TemporaryDirectory(prefix="vr-live-idempotent-") as temp:
        store = ReleaseStore(Path(temp))
        store.publish({"epoch": 1, "zone": candidate["zone"]}, verify_candidate=lambda _: True)
        receipt_errors = check_candidate(
            candidate, receipts, authority_public, artifacts=artifacts,
            require_dnskey_challenges=dnskey_challenge_mode == "softhsm",
        )
        verify = lambda _artifact: not receipt_errors
        first = publish_idempotently(store, candidate, verify_candidate=verify)
        tx_path = store.transactions / f"{candidate['epoch']:020d}-{artifact_id(candidate)}.json"
        journal_before = json.loads(tx_path.read_text(encoding="utf-8"))["state"]
        replay = publish_idempotently(store, candidate, verify_candidate=verify)
        journal_after = json.loads(tx_path.read_text(encoding="utf-8"))["state"]
        active = store.active()
        scenarios["idempotent_adapter_same_candidate_replay"] = {
            "state": replay["state"],
            "active_epoch": active["epoch"] if active else None,
            "first_commit_state": first["state"],
            "journal_state_before_replay": journal_before,
            "journal_state_after_replay": journal_after,
            "journal_untouched": replay.get("journal_untouched", False),
            "idempotent_replay": replay.get("idempotent_replay", False),
        }
        invalid_receipt_errors = check_candidate(
            candidate, bad_signature, authority_public, artifacts=artifacts,
            require_dnskey_challenges=dnskey_challenge_mode == "softhsm",
        )
        invalid_replay = publish_idempotently(
            store,
            candidate,
            verify_candidate=lambda _artifact: not invalid_receipt_errors,
        )
        scenarios["active_candidate_replay_with_invalid_receipt"] = {
            "state": invalid_replay["state"],
            "active_epoch": store.active()["epoch"],
            "journal_state_after_rejection": json.loads(tx_path.read_text(encoding="utf-8"))["state"],
            "journal_untouched": invalid_replay.get("journal_untouched", False),
            "errors": invalid_receipt_errors,
        }

    expected = {
        "healthy_dual_signer_candidate": ("COMMITTED", 2),
        "missing_signer_b_receipt": ("ABORTED", 1),
        "zone_artifact_changed_after_receipt": ("ABORTED", 1),
        "receipt_replayed_into_next_epoch": ("ABORTED", 2),
        "receipt_signature_corrupted": ("ABORTED", 1),
        "same_receipt_replayed_after_commit": ("ABORTED", 2),
        "idempotent_adapter_same_candidate_replay": ("COMMITTED", 2),
        "active_candidate_replay_with_invalid_receipt": ("ABORTED", 2),
    }
    if dnskey_challenge_mode == "softhsm":
        expected["missing_assigned_dnskey_challenge"] = ("ABORTED", 1)
        expected["corrupted_dnskey_challenge_signature"] = ("ABORTED", 1)
    passed = {
        name: (scenarios[name]["state"], scenarios[name]["active_epoch"]) == verdict
        for name, verdict in expected.items()
    }
    baseline_replay = scenarios["same_receipt_replayed_after_commit"]
    passed["same_receipt_replayed_after_commit"] = (
        passed["same_receipt_replayed_after_commit"]
        and baseline_replay["journal_state_immediately_after_replay"] == "ABORTED"
        and baseline_replay["journal_state_after_recovery"] == "COMMITTED"
        and baseline_replay["recovery_counts"]["repaired"] == 1
    )
    guarded_replay = scenarios["idempotent_adapter_same_candidate_replay"]
    passed["idempotent_adapter_same_candidate_replay"] = (
        passed["idempotent_adapter_same_candidate_replay"]
        and guarded_replay["journal_state_before_replay"] == "COMMITTED"
        and guarded_replay["journal_state_after_replay"] == "COMMITTED"
        and guarded_replay["journal_untouched"] is True
        and guarded_replay["idempotent_replay"] is True
    )
    invalid_active_replay = scenarios["active_candidate_replay_with_invalid_receipt"]
    passed["active_candidate_replay_with_invalid_receipt"] = (
        passed["active_candidate_replay_with_invalid_receipt"]
        and invalid_active_replay["journal_state_after_rejection"] == "COMMITTED"
        and invalid_active_replay["journal_untouched"] is True
    )
    if receipt_key_mode == "softhsm":
        scope = "Receipts are bound to real OpenDNSSEC/SoftHSM-signed zone artifacts and saved live dual-DS evidence. A/B receipt signatures use distinct sensitive, non-extractable RSA objects in their respective SoftHSM PKCS#11 tokens; the authority key remains software-generated."
        scope_warning = "SoftHSM is a software token, not a physical HSM, and both signer operations run on one host. This does not prove independent participants, an isolated authorization authority, or automated DNS publication."
    elif receipt_key_mode == "softhsm_processes":
        scope = "Receipts are bound to real OpenDNSSEC/SoftHSM-signed zone artifacts and saved live dual-DS evidence. A/B receipt signatures use distinct sensitive, non-extractable RSA objects in their respective SoftHSM PKCS#11 tokens. Each signer's key preparation and receipt issuance run in separate child processes; the controller signs the authorization and retains the authority private key in software."
        scope_warning = "This demonstrates same-host process separation only: both workers run under the same OS identity and SoftHSM is a software token. It does not prove independent participants, host-level credential isolation, physical-HSM behavior, an isolated authorization authority, or automated DNS publication."
    else:
        scope = "Receipts are bound to the SHA-256 manifest of real OpenDNSSEC/SoftHSM-signed zone artifacts and the saved live dual-DS evidence. Receipt and authority keys are separate software-generated RSA keys in one local harness."
        scope_warning = "This does not prove physically independent participants, HSM-protected receipt keys, or automated DNS endpoint publication. The frozen reference implementation is imported read-only."

    if dnskey_challenge_mode == "softhsm":
        scope += " Every assigned DNSSEC KSK and ZSK also signed a fresh TXT challenge containing signer, key tag, zone, epoch, candidate hash, and per-key nonce; each RRSIG was verified against that signer's candidate DNSKEY RRset before receipt issuance."
        scope_warning += " Challenge keys are SoftHSM software tokens on the same host; this proves use of those configured token objects, not physical-HSM provenance or independent-host attribution."
    return {
        "evidence_class": (
            "live_softhsm_signed_zone_pkcs11_receipt_gate_separate_processes"
            if receipt_key_mode == "softhsm_processes"
            else "live_softhsm_signed_zone_pkcs11_receipt_gate"
            if receipt_key_mode == "softhsm"
            else "live_hsm_signed_zone_software_receipt_gate"
        ),
        "is_paper_experiment_result": False,
        "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
        "scope": scope,
        "scope_warning": scope_warning,
        "receipt_key_mode": receipt_key_mode,
        "receipt_key_metadata": receipt_key_metadata,
        "dnssec_verification": {"parent": stage_evidence["parent_dnssec_verify"], "signers": zone_validation},
        "per_rrset_dnssec_verification": artifact_proofs,
        "dual_stage_evidence": stage_evidence,
        "candidate_artifact_id": artifact_id(candidate),
        "candidate": candidate,
        "_candidate_artifacts": artifacts,
        "dnskey_challenges_verified": dnskey_challenge_mode == "softhsm",
        "dnskey_challenge_assignment_count": sum(len(tags) for tags in key_assignments.values()),
        "authority_public_key_der_b64": authority_public_b64,
        "receipts": receipts,
        "scenarios": scenarios,
        "passed": passed,
        "all_passed": all(passed.values()),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument(
        "--receipt-key-mode",
        choices=("software", "softhsm", "softhsm_processes"),
        default="software",
    )
    parser.add_argument("--output-suffix", default="")
    parser.add_argument(
        "--dnskey-challenge-mode", choices=("none", "softhsm"), default="none",
        help="Require a fresh SoftHSM DNSSEC TXT challenge signature from every assigned key.",
    )
    parser.add_argument(
        "--artifact-revision", default="",
        help="Append a harmless zone-file comment to create a distinct, still DNSSEC-valid test artifact.",
    )
    args = parser.parse_args()
    if args.output_suffix and not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", args.output_suffix):
        parser.error("--output-suffix must contain 1-32 letters, digits, underscores, or hyphens")
    if args.artifact_revision and not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", args.artifact_revision):
        parser.error("--artifact-revision must contain 1-40 letters, digits, underscores, or hyphens")
    result = run(args.run_dir, args.receipt_key_mode, args.dnskey_challenge_mode, args.artifact_revision)
    output_name = {
        "software": "live_receipt_gate",
        "softhsm": "live_receipt_gate_softhsm",
        "softhsm_processes": "live_receipt_gate_softhsm_processes",
    }[args.receipt_key_mode]
    if args.output_suffix:
        output_name += "_" + args.output_suffix
    output_dir = args.run_dir / output_name
    output_dir.mkdir(parents=True, exist_ok=True)
    # Keep the published evidence separate from the full result to simplify verification.
    full = dict(result)
    candidate_artifacts = full.pop("_candidate_artifacts")
    artifact_dir = output_dir / "candidate_zones"
    artifact_dir.mkdir()
    for signer, data in candidate_artifacts.items():
        (artifact_dir / f"signer-{signer}.zone").write_bytes(data)
    receipt_bundle = {
        "receipt_key_mode": full["receipt_key_mode"],
        "receipt_key_metadata": full["receipt_key_metadata"],
        "candidate_artifact_id": full["candidate_artifact_id"],
        "authority_public_key_der_b64": full.pop("authority_public_key_der_b64"),
        "receipts": full.pop("receipts"),
        "candidate": full["candidate"],
    }
    (output_dir / "candidate_and_receipts.json").write_text(
        json.dumps(receipt_bundle, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "gate_results.json").write_text(json.dumps(full, indent=2) + "\n", encoding="utf-8")
    sums = []
    for path in sorted(output_dir.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS.txt":
            sums.append(f"{sha256(path.read_bytes())}  {path.relative_to(output_dir).as_posix()}\n")
    (output_dir / "SHA256SUMS.txt").write_text("".join(sums), encoding="utf-8")
    print(json.dumps({k: v for k, v in full.items() if k not in ("candidate",)}, indent=2))
    print(f"Saved live receipt evidence under {output_dir}")
    raise SystemExit(0 if result["all_passed"] else 1)


if __name__ == "__main__":
    main()
