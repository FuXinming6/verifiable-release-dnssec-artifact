"""Minimal RFC 4034 RSA/SHA-256 (algorithm 8) TXT RRSIG challenge.

This is a software protocol fixture, not an HSM or a general DNSSEC parser.
The signed input is RRSIG RDATA without its signature followed by the
canonical single-RR TXT RRset, as specified by RFC 4034 section 3.1.8.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def dns_name_wire(name: str) -> bytes:
    labels = name.rstrip(".").lower().split(".")
    if not labels or any(not label or len(label.encode("ascii")) > 63 for label in labels):
        raise ValueError("invalid DNS name")
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels) + b"\x00"


def dnskey_rdata(public: rsa.RSAPublicKey, flags: int = 256) -> bytes:
    numbers = public.public_numbers()
    exponent = numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")
    modulus = numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")
    # RFC 3110 encodes the RSA modulus as an unsigned big-endian integer,
    # not DER INTEGER encoding; a high first bit needs no sign-padding byte.
    if len(exponent) < 256:
        encoded_exponent = bytes([len(exponent)]) + exponent
    else:
        encoded_exponent = b"\x00" + len(exponent).to_bytes(2, "big") + exponent
    return struct.pack("!HBB", flags, 3, 8) + encoded_exponent + modulus


def dnskey_key_tag(rdata: bytes) -> int:
    total = sum(byte << 8 if index % 2 == 0 else byte for index, byte in enumerate(rdata))
    total += (total >> 16) & 0xFFFF
    return total & 0xFFFF


def challenge_txt_rrset(*, zone: str, epoch: int, nonce: bytes, ttl: int = 60) -> tuple[str, bytes]:
    if len(nonce) < 16 or len(nonce) > 96:
        raise ValueError("nonce must contain 16-96 bytes")
    if epoch < 0:
        raise ValueError("negative epoch")
    owner = f"_vr-{epoch}.{zone.rstrip('.').lower()}."
    txt = b"vr2:" + str(epoch).encode("ascii") + b":" + nonce.hex().encode("ascii")
    if len(txt) > 255:
        raise ValueError("TXT string too long")
    rdata = bytes([len(txt)]) + txt
    canonical_rr = dns_name_wire(owner) + struct.pack("!HHIH", 16, 1, ttl, len(rdata)) + rdata
    return owner, canonical_rr


@dataclass(frozen=True)
class ChallengeRRSIG:
    owner: str
    rrset_wire: bytes
    rrsig_rdata: bytes

    @property
    def wire(self) -> bytes:
        return self.rrsig_rdata


def make_challenge_rrsig(
    private: rsa.RSAPrivateKey,
    *,
    zone: str,
    epoch: int,
    nonce: bytes,
    inception: int,
    expiration: int,
    ttl: int = 60,
) -> ChallengeRRSIG:
    if expiration <= inception:
        raise ValueError("invalid signature interval")
    owner, rrset = challenge_txt_rrset(zone=zone, epoch=epoch, nonce=nonce, ttl=ttl)
    labels = len(owner.rstrip(".").split("."))
    tag = dnskey_key_tag(dnskey_rdata(private.public_key()))
    header = struct.pack("!HBBIIIH", 16, 8, labels, ttl, expiration, inception, tag)
    unsigned_rdata = header + dns_name_wire(zone)
    signature = private.sign(unsigned_rdata + rrset, padding.PKCS1v15(), hashes.SHA256())
    return ChallengeRRSIG(owner, rrset, unsigned_rdata + signature)


def verify_challenge_rrsig(
    public: rsa.RSAPublicKey,
    challenge: ChallengeRRSIG,
    *,
    zone: str,
    epoch: int,
    nonce: bytes,
    now: int,
    ttl: int = 60,
) -> bool:
    try:
        expected_owner, expected_rrset = challenge_txt_rrset(zone=zone, epoch=epoch, nonce=nonce, ttl=ttl)
        if challenge.owner != expected_owner or challenge.rrset_wire != expected_rrset:
            return False
        header = challenge.rrsig_rdata[:18]
        covered, algorithm, labels, original_ttl, expiration, inception, tag = struct.unpack("!HBBIIIH", header)
        if (covered, algorithm, labels, original_ttl, tag) != (
            16, 8, len(expected_owner.rstrip(".").split(".")), ttl,
            dnskey_key_tag(dnskey_rdata(public)),
        ):
            return False
        if not inception <= now <= expiration:
            return False
        prefix = header + dns_name_wire(zone)
        if challenge.rrsig_rdata[: len(prefix)] != prefix:
            return False
        signature = challenge.rrsig_rdata[len(prefix):]
        public.verify(signature, prefix + expected_rrset, padding.PKCS1v15(), hashes.SHA256())
        return True
    except (ValueError, InvalidSignature, UnicodeError, struct.error):
        return False


def dnskey_fingerprint(public: rsa.RSAPublicKey) -> str:
    return hashlib.sha256(dnskey_rdata(public)).hexdigest()
