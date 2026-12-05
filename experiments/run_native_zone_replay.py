#!/usr/bin/env python3
"""Offline release-gate replay over archived native OpenDNSSEC signed zones.

This verifies actual archived DNSSEC RRSIGs under the candidate DNSKEY
projection. It does not contact a live HSM, DNS server, or resolver.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import struct
import sys
import tempfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from methods.release_transaction import ReleaseStore  # noqa: E402

TYPE = {"A": 1, "NS": 2, "SOA": 6, "RRSIG": 46, "NSEC": 47, "DNSKEY": 48}


def name_wire(name: str) -> bytes:
    labels = name.rstrip(".").lower().split(".")
    if not labels or any(not item or len(item.encode("ascii")) > 63 for item in labels):
        raise ValueError(f"invalid DNS name: {name}")
    return b"".join(bytes((len(item),)) + item.encode("ascii") for item in labels) + b"\0"


def nsec_bitmap(types: list[str]) -> bytes:
    codes = sorted({TYPE[item] for item in types})
    windows: dict[int, list[int]] = defaultdict(list)
    for code in codes:
        windows[code // 256].append(code % 256)
    output = bytearray()
    for window, offsets in sorted(windows.items()):
        length = max(offsets) // 8 + 1
        bits = bytearray(length)
        for offset in offsets:
            bits[offset // 8] |= 1 << (7 - offset % 8)
        output += bytes((window, length)) + bits
    return bytes(output)


def key_tag(rdata: bytes) -> int:
    total = sum(byte << 8 if index % 2 == 0 else byte for index, byte in enumerate(rdata))
    total += (total >> 16) & 0xFFFF
    return total & 0xFFFF


def rsa_public_from_dnskey(rdata: bytes) -> rsa.RSAPublicKey:
    flags, protocol, algorithm = struct.unpack("!HBB", rdata[:4])
    if flags not in (256, 257) or protocol != 3 or algorithm != 8:
        raise ValueError("unsupported DNSKEY profile")
    size = rdata[4]
    start = 5
    if size == 0:
        size = int.from_bytes(rdata[5:7], "big")
        start = 7
    exponent = int.from_bytes(rdata[start:start + size], "big")
    modulus = int.from_bytes(rdata[start + size:], "big")
    return rsa.RSAPublicNumbers(exponent, modulus).public_key()


def record_rdata(kind: str, fields: list[str]) -> bytes:
    if kind == "A":
        values = [int(part) for part in fields[0].split(".")]
        if len(values) != 4 or any(value < 0 or value > 255 for value in values):
            raise ValueError("invalid A record")
        return bytes(values)
    if kind == "NS":
        return name_wire(fields[0])
    if kind == "SOA":
        return name_wire(fields[0]) + name_wire(fields[1]) + struct.pack(
            "!IIIII", *(int(value) for value in fields[2:7])
        )
    if kind == "DNSKEY":
        return struct.pack("!HBB", int(fields[0]), int(fields[1]), int(fields[2])) + base64.b64decode(fields[3])
    if kind == "NSEC":
        return name_wire(fields[0]) + nsec_bitmap(fields[1:])
    raise ValueError(f"unsupported RR type: {kind}")


def read_lines(path: Path) -> list[tuple[str, int, str, list[str]]]:
    rows = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        clean = raw.split(";", 1)[0].strip()
        if not clean:
            continue
        parts = clean.split()
        if len(parts) < 5 or parts[2] != "IN":
            raise ValueError(f"unsupported zone syntax: {raw[:70]}")
        rows.append((parts[0].lower(), int(parts[1]), parts[3], parts[4:]))
    return rows


def read_projection(path: Path) -> list[bytes]:
    projection = []
    for _, _, kind, fields in read_lines(path):
        if kind != "DNSKEY":
            raise ValueError("projection contains non-DNSKEY record")
        projection.append(record_rdata(kind, fields))
    return sorted(projection)


def read_zone(path: Path) -> tuple[dict[tuple[str, str], list[tuple[int, bytes]]], list[dict], list[bytes]]:
    groups: dict[tuple[str, str], list[tuple[int, bytes]]] = defaultdict(list)
    signatures = []
    for owner, ttl, kind, fields in read_lines(path):
        if kind == "RRSIG":
            covered, algorithm, labels, original_ttl = fields[0], int(fields[1]), int(fields[2]), int(fields[3])
            expiration = int(datetime.strptime(fields[4], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc).timestamp())
            inception = int(datetime.strptime(fields[5], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc).timestamp())
            tag, signer = int(fields[6]), fields[7].lower()
            head = struct.pack("!HBBIIIH", TYPE[covered], algorithm, labels, original_ttl, expiration, inception, tag) + name_wire(signer)
            signatures.append({"group": (owner, covered), "head": head, "signature": base64.b64decode(fields[8]),
                               "algorithm": algorithm, "labels": labels, "ttl": original_ttl,
                               "expiration": expiration, "inception": inception, "tag": tag})
        else:
            groups[(owner, kind)].append((ttl, record_rdata(kind, fields)))
    dnskeys = sorted(rdata for _, rdata in groups.get(("lab.test.", "DNSKEY"), []))
    return groups, signatures, dnskeys


def verify_signature(entry: dict, groups: dict, projection: list[bytes], now: int) -> tuple[str | None, bytes | None]:
    group = entry["group"]
    records = groups.get(group)
    if not records:
        return "missing signed RRset", None
    if entry["algorithm"] != 8 or not entry["inception"] <= now <= entry["expiration"]:
        return "algorithm or validity period mismatch", None
    if entry["labels"] != len(group[0].rstrip(".").split(".")):
        return "owner label mismatch", None
    payload = bytearray(entry["head"])
    for _, rdata in sorted(records, key=lambda row: row[1]):
        payload += name_wire(group[0]) + struct.pack("!HHIH", TYPE[group[1]], 1, entry["ttl"], len(rdata)) + rdata
    for key in projection:
        if key_tag(key) != entry["tag"]:
            continue
        flags = int.from_bytes(key[:2], "big")
        if (group[1] == "DNSKEY") != (flags == 257):
            continue
        try:
            rsa_public_from_dnskey(key).verify(entry["signature"], bytes(payload), padding.PKCS1v15(), hashes.SHA256())
            return None, key
        except (InvalidSignature, ValueError):
            pass
    return "no projection-key verification", None


def inspect_scenario(base: Path, scenario: str, model: str, trust_name: str, now: int) -> dict:
    projection = read_projection(base / "trust" / trust_name)
    endpoints = {}
    content_digests = []
    common_digests = []
    key_assignments = []
    for signer in ("A", "B"):
        zone_path = base / "matrix" / scenario / signer / "signed" / "lab.test"
        groups, signatures, published_keys = read_zone(zone_path)
        errors = []
        if published_keys != projection:
            errors.append("published DNSKEY set differs from candidate projection")
        signed_groups = {entry["group"] for entry in signatures}
        if signed_groups != set(groups):
            errors.append("unsigned or unexpected RRset group")
        verified_keys: set[bytes] = set()
        verified_ksks: set[bytes] = set()
        verified_zsks: set[bytes] = set()
        verified_count = 0
        for entry in signatures:
            problem, matched_key = verify_signature(entry, groups, projection, now)
            if problem:
                errors.append(f"{entry['group'][0]} {entry['group'][1]}: {problem}")
            else:
                verified_count += 1
                verified_keys.add(matched_key)
                (verified_ksks if entry["group"][1] == "DNSKEY" else verified_zsks).add(matched_key)
        if model == "I":
            # Each archived signer output must verify under distinct KSK/ZSK
            # keys. This does not prove live HSM possession or non-delegation.
            if not verified_ksks:
                errors.append("no valid archived KSK signature")
            if not verified_zsks:
                errors.append("no valid archived ZSK signature")
        canonical_unsigned = sorted(
            name_wire(owner) + struct.pack("!HHIH", TYPE[kind], 1, ttl, len(rdata)) + rdata
            for (owner, kind), records in groups.items() for ttl, rdata in records
        )
        content_digest = hashlib.sha256(b"".join(canonical_unsigned)).hexdigest()
        content_digests.append(content_digest)
        common_unsigned = sorted(
            name_wire(owner) + struct.pack("!HHIH", TYPE[kind], 1, ttl, len(rdata)) + rdata
            for (owner, kind), records in groups.items() for ttl, rdata in records
            if kind != "SOA"
        )
        common_digests.append(hashlib.sha256(b"".join(common_unsigned)).hexdigest())
        key_assignments.append(verified_keys)
        endpoints[signer] = {"rrsig_count": len(signatures), "rrset_count": len(groups),
                             "verified_signature_count": verified_count,
                             "content_sha256": content_digest, "common_non_soa_sha256": common_digests[-1],
                             "errors": errors}
    # Equality across serving paths is an experiment-specific consistency
    # diagnostic, not a DNSSEC/RFC 8901 validity precondition. Each path may
    # legitimately publish different SOA or other operationally allowed data.
    endpoints["full_content_equal"] = len(set(content_digests)) == 1
    endpoints["common_non_soa_equal"] = len(set(common_digests)) == 1
    if model == "I" and key_assignments[0] & key_assignments[1]:
        endpoints.setdefault("fleet_errors", []).append("independent signer verified-key fingerprints overlap")
    endpoints["candidate_projection_sha256"] = hashlib.sha256(b"".join(projection)).hexdigest()
    endpoints["verdict"] = "COMMIT" if all(not endpoints[s]["errors"] for s in ("A", "B")) and not endpoints.get("fleet_errors") else "ABORT"
    return endpoints


def run(base: Path, now: int) -> dict:
    scenarios = {}
    for name, model, trust in (("S1", "R", "shared.keys"), ("S2", "R", "a.keys"), ("S6", "I", "union.keys")):
        scenarios[name] = inspect_scenario(base, name, model, trust, now)
    expected = {"S1": "COMMIT", "S2": "ABORT", "S6": "COMMIT"}
    passes = {name: scenarios[name]["verdict"] == verdict for name, verdict in expected.items()}
    with tempfile.TemporaryDirectory() as directory:
        store = ReleaseStore(Path(directory))
        store.publish({"epoch": 1, "zone": "lab.test."}, verify_candidate=lambda _: True)
        faulty = store.publish({"epoch": 2, "zone": "lab.test.", "scenario": "S2"},
                               verify_candidate=lambda _: scenarios["S2"]["verdict"] == "COMMIT")
        scenarios["S2"]["transaction_state"] = faulty["state"]
        scenarios["S2"]["active_epoch_after_abort"] = store.active()["epoch"]
        passes["S2_preserves_old_epoch"] = faulty["state"] == "ABORTED" and store.active()["epoch"] == 1
    return {"evidence_class": "archived_native_zone_offline_replay",
            "scope_warning": "Archived OpenDNSSEC/SoftHSM RRSIGs only; no live PKCS#11 challenge, v2 receipt, DS validation, BIND, or resolver run.",
            "time_utc_epoch": now, "scenarios": scenarios, "passed": passes, "all_passed": all(passes.values())}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-root", type=Path, required=True)
    parser.add_argument("--now-utc", default="2026-10-12T00:00:00+00:00")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    now = int(datetime.fromisoformat(args.now_utc).timestamp())
    result = run(args.evidence_root, now)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({name: {"verdict": row["verdict"], "errors": {s: row[s]["errors"][:2] for s in ("A", "B")}}
                      for name, row in result["scenarios"].items()}, indent=2))
    raise SystemExit(0 if result["all_passed"] else 1)


if __name__ == "__main__":
    main()
