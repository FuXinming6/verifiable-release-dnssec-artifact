#!/usr/bin/env python3
"""Fresh DNSSEC TXT challenges signed by assigned SoftHSM DNSKEYs."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

import dns.dnssec
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import dns.zone


def canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


class _SoftHSMKey(dns.dnssec.GenericPrivateKey):
    """dnspython adapter; private-key operations stay in the SoftHSM token."""

    def __init__(self, signer: str, pin: str, object_id: str):
        self.signer = signer
        self.pin = pin
        self.object_id = object_id

    def sign(self, data: bytes, verify: bool = False) -> bytes:
        del verify
        with tempfile.TemporaryDirectory(prefix="vr-dnskey-challenge-") as temp:
            temp = Path(temp)
            src, dst = temp / "data.bin", temp / "signature.bin"
            src.write_bytes(data)
            env = dict(os.environ)
            lab = Path(__file__).resolve().parent.parent
            env["SOFTHSM2_CONF"] = str(lab / "config" / "softhsm2.conf")
            proc = subprocess.run(
                [
                    "/usr/bin/pkcs11-tool", "--module", "/usr/lib/softhsm/libsofthsm2.so",
                    "--token-label", f"VR-JISA-{self.signer}", "--login", "--pin", self.pin,
                    "--sign", "--mechanism", "SHA256-RSA-PKCS", "--id", self.object_id,
                    "--input-file", str(src), "--output-file", str(dst),
                ],
                capture_output=True, text=True, env=env, check=False,
            )
            if proc.returncode != 0 or not dst.is_file():
                raise RuntimeError(f"SoftHSM DNSKEY signing failed for signer-{self.signer}: {proc.stderr.strip()}")
            signature = dst.read_bytes()
            if len(signature) != 256:
                raise RuntimeError("Unexpected RSA-2048 DNSKEY signature size")
            return signature

    def public_key(self):
        return None

    @classmethod
    def from_pem(cls, key: bytes, password: bytes | None = None):
        raise NotImplementedError("SoftHSM private keys are not exportable")

    def to_pem(self, password: bytes | None = None) -> bytes:
        raise NotImplementedError("SoftHSM private keys are not exportable")


def assigned_key_tags(signing: dict) -> dict[str, list[int]]:
    assignments = {}
    for signer in ("A", "B"):
        raw_tags = [int(row["keytag"]) for row in signing[signer]["key_records"]]
        if len(raw_tags) != len(set(raw_tags)):
            raise ValueError(f"signer-{signer} has ambiguous or duplicate DNSSEC key tags")
        tags = sorted(raw_tags)
        if not tags:
            raise ValueError(f"signer-{signer} has no DNSSEC key assignments")
        assignments[signer] = tags
    return assignments


def unique_dnskeys_by_tag(records):
    """Fail closed: this prototype's tag-only policies cannot identify collisions."""
    keys = {}
    for record in records:
        tag = dns.dnssec.key_id(record)
        if tag in keys:
            raise ValueError(f"ambiguous DNSKEY key tag {tag}: collision unsupported")
        keys[tag] = record
    return keys


def _dnskeys(artifact: bytes, zone_text: str):
    origin = dns.name.from_text(zone_text)
    parsed = dns.zone.from_text(artifact.decode("utf-8"), origin=origin, relativize=False)
    rdataset = parsed.get_rdataset(origin, dns.rdatatype.DNSKEY)
    if rdataset is None:
        raise ValueError(f"signed artifact has no DNSKEY RRset for {origin}")
    return origin, rdataset, unique_dnskeys_by_tag(rdataset)


def create_challenges(
    candidate: dict,
    signing: dict,
    artifacts: dict[str, bytes],
    pins: dict[str, str],
    signers: tuple[str, ...] = ("A", "B"),
) -> dict[str, list[dict]]:
    """Sign one fresh TXT RRset per assigned DNSKEY and immediately verify it."""
    result: dict[str, list[dict]] = {}
    for signer in signers:
        origin, dnskey_set, dnskeys = _dnskeys(artifacts[signer], candidate["zone"])
        rows = signing[signer]["key_records"]
        assignments = {int(row["keytag"]): row for row in rows}
        if len(assignments) != len(rows):
            raise ValueError(f"signer-{signer} has ambiguous or duplicate DNSSEC key tags")
        expected_tags = candidate["key_assignments"].get(signer, [])
        if sorted(assignments) != sorted(expected_tags):
            raise ValueError(f"signer-{signer} assignment metadata does not match candidate")
        proofs = []
        for key_tag in expected_tags:
            metadata = assignments[key_tag]
            dnskey = dnskeys.get(key_tag)
            if dnskey is None or int(dnskey.algorithm) != int(metadata["algorithm"]):
                raise ValueError(f"assigned DNSKEY {key_tag} is absent or has wrong algorithm")
            nonce = candidate["key_challenge_nonces"][signer][str(key_tag)]
            challenge = {
                "protocol": "VR-DNSKEY-TXT-CHALLENGE-v1",
                "zone": candidate["zone"],
                "epoch": candidate["epoch"],
                "candidate_hash": candidate["content_hash"],
                "signer": signer,
                "key_tag": key_tag,
                "algorithm": int(dnskey.algorithm),
                "nonce": nonce,
            }
            encoded = base64.urlsafe_b64encode(canonical_json(challenge)).decode().rstrip("=")
            chunks = [encoded[i:i + 200] for i in range(0, len(encoded), 200)]
            owner = dns.name.from_text(f"_vr-{signer.lower()}-{key_tag}-{nonce[:12]}._challenge.{candidate['zone']}")
            ttl = 300
            rrset = dns.rrset.from_text(owner, ttl, "IN", "TXT", *[f'"{chunk}"' for chunk in chunks])
            now = int(dt.datetime.now(dt.timezone.utc).timestamp())
            key = _SoftHSMKey(signer, pins[signer], str(metadata["cka_id"]))
            rrsig = dns.dnssec.sign(
                rrset, key, origin, dnskey, inception=now - 5, expiration=now + 600, origin=origin,
            )
            sigset = dns.rrset.from_rdata(owner, ttl, rrsig)
            dns.dnssec.validate(rrset, sigset, {origin: dnskey_set}, origin=origin)
            proofs.append({
                "signer": signer,
                "key_tag": key_tag,
                "algorithm": int(dnskey.algorithm),
                "nonce": nonce,
                "candidate_hash": candidate["content_hash"],
                "owner": owner.to_text(),
                "ttl": ttl,
                "txt_chunks": chunks,
                "rrsig": rrsig.to_text(),
                "issued_at_unix": now - 5,
            })
        result[signer] = proofs
    return result


def verify_challenges(candidate: dict, artifacts: dict[str, bytes]) -> list[str]:
    errors: list[str] = []
    proof_set = candidate.get("dnskey_challenge_proofs")
    assignments = candidate.get("key_assignments")
    nonces = candidate.get("key_challenge_nonces")
    if not isinstance(proof_set, dict) or not isinstance(assignments, dict) or not isinstance(nonces, dict):
        return ["missing DNSKEY challenge proofs, assignments, or nonces"]
    if candidate.get("dnskey_challenge_required") is not True:
        errors.append("candidate does not mark DNSKEY challenges as required")
    seen_nonces: set[str] = set()
    for signer in ("A", "B"):
        try:
            origin, dnskey_set, dnskeys = _dnskeys(artifacts[signer], candidate["zone"])
        except Exception as exc:
            errors.append(f"{signer}: cannot load candidate DNSKEY set: {exc}")
            continue
        raw_expected = [int(tag) for tag in assignments.get(signer, [])]
        if len(raw_expected) != len(set(raw_expected)):
            errors.append(f"{signer}: ambiguous or duplicate DNSSEC key assignments")
            continue
        expected = set(raw_expected)
        proofs = proof_set.get(signer, [])
        seen: set[int] = set()
        for proof in proofs:
            try:
                key_tag = int(proof["key_tag"])
                if key_tag in seen:
                    raise ValueError("duplicate key challenge")
                seen.add(key_tag)
                if proof["signer"] != signer or proof["candidate_hash"] != candidate["content_hash"]:
                    raise ValueError("challenge is not bound to this signer and candidate")
                if proof["nonce"] != nonces[signer][str(key_tag)]:
                    raise ValueError("challenge nonce mismatch")
                if proof["nonce"] in seen_nonces:
                    raise ValueError("challenge nonce reused across assigned keys")
                seen_nonces.add(proof["nonce"])
                dnskey = dnskeys.get(key_tag)
                if dnskey is None or int(dnskey.algorithm) != int(proof["algorithm"]):
                    raise ValueError("challenge key is absent or algorithm mismatches")
                challenge = {
                    "protocol": "VR-DNSKEY-TXT-CHALLENGE-v1",
                    "zone": candidate["zone"],
                    "epoch": candidate["epoch"],
                    "candidate_hash": candidate["content_hash"],
                    "signer": signer,
                    "key_tag": key_tag,
                    "algorithm": int(dnskey.algorithm),
                    "nonce": proof["nonce"],
                }
                encoded = base64.urlsafe_b64encode(canonical_json(challenge)).decode().rstrip("=")
                chunks = [encoded[i:i + 200] for i in range(0, len(encoded), 200)]
                if chunks != proof["txt_chunks"]:
                    raise ValueError("TXT challenge payload mismatch")
                owner = dns.name.from_text(proof["owner"])
                expected_owner = dns.name.from_text(
                    f"_vr-{signer.lower()}-{key_tag}-{proof['nonce'][:12]}._challenge.{candidate['zone']}"
                )
                if owner != expected_owner:
                    raise ValueError("TXT challenge owner mismatch")
                rrset = dns.rrset.from_text(owner, int(proof["ttl"]), "IN", "TXT", *[f'"{c}"' for c in chunks])
                rrsig = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.RRSIG, proof["rrsig"], origin=origin, relativize=False)
                if int(rrsig.key_tag) != key_tag or int(rrsig.algorithm) != int(dnskey.algorithm):
                    raise ValueError("RRSIG key tag or algorithm mismatch")
                signed_at = int(rrsig.inception)
                if abs(int(proof["issued_at_unix"]) - signed_at) > 5:
                    raise ValueError("recorded challenge time differs from signed RRSIG inception")
                age = time.time() - signed_at
                if age < -60 or age > 300:
                    raise ValueError("challenge is outside the 300-second freshness window")
                sigset = dns.rrset.from_rdata(owner, int(proof["ttl"]), rrsig)
                dns.dnssec.validate(rrset, sigset, {origin: dnskey_set}, origin=origin)
            except Exception as exc:
                errors.append(f"{signer}: invalid challenge proof: {exc}")
        if seen != expected:
            errors.append(f"{signer}: challenge key set mismatch (expected {sorted(expected)}, got {sorted(seen)})")
        proof_hashes = sorted(sha256(canonical_json(proof)) for proof in proofs)
        if candidate.get("dnskey_challenge_hashes", {}).get(signer) != proof_hashes:
            errors.append(f"{signer}: challenge proof hash manifest mismatch")
        expected_root = sha256(canonical_json({
            "zone_rrsig_root": candidate.get("zone_rrsig_roots", {}).get(signer),
            "dnskey_challenge_hashes": proof_hashes,
        }))
        if candidate.get("witness_roots", {}).get(signer) != expected_root:
            errors.append(f"{signer}: receipt witness root does not bind challenge proofs")
    return errors


def bind_proofs_into_witnesses(candidate: dict) -> None:
    """Make receipt witness roots commit to the fresh per-key challenge proofs."""
    for signer in ("A", "B"):
        proofs = candidate["dnskey_challenge_proofs"][signer]
        proof_hashes = sorted(sha256(canonical_json(proof)) for proof in proofs)
        candidate.setdefault("zone_rrsig_roots", {})[signer] = candidate["witness_roots"][signer]
        candidate.setdefault("dnskey_challenge_hashes", {})[signer] = proof_hashes
        previous = candidate["witness_roots"][signer]
        candidate["witness_roots"][signer] = sha256(canonical_json({
            "zone_rrsig_root": previous,
            "dnskey_challenge_hashes": proof_hashes,
        }))
        candidate["witness_counts"][signer] += len(proofs)

    for signer in ("A", "B"):
        proofs = candidate["dnskey_challenge_proofs"].get(signer, [])
        proof_hashes = sorted(sha256(canonical_json(proof)) for proof in proofs)
        if candidate.get("dnskey_challenge_hashes", {}).get(signer) != proof_hashes:
            raise ValueError(f"{signer}: challenge proof hash manifest mismatch")
        expected_root = sha256(canonical_json({
            "zone_rrsig_root": candidate.get("zone_rrsig_roots", {}).get(signer),
            "dnskey_challenge_hashes": proof_hashes,
        }))
        if candidate.get("witness_roots", {}).get(signer) != expected_root:
            raise ValueError(f"{signer}: combined witness root does not bind DNSKEY challenges")
