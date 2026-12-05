"""Negative controls for the archived-zone replay; no live HSM is involved."""

from __future__ import annotations

import argparse
import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_native_zone_replay as replay  # noqa: E402


class NativeZoneReplayControls(unittest.TestCase):
    evidence_root: Path

    @classmethod
    def setUpClass(cls) -> None:
        if not cls.evidence_root.is_dir():
            raise FileNotFoundError(cls.evidence_root)
        cls.now = 1791763200  # 2026-10-12 00:00:00 UTC

    def test_expected_archived_scenarios(self) -> None:
        result = replay.run(self.evidence_root, self.now)
        self.assertTrue(result["all_passed"])
        self.assertEqual(result["scenarios"]["S6"]["A"]["verified_signature_count"], 8)
        self.assertEqual(result["scenarios"]["S6"]["B"]["verified_signature_count"], 8)

    def test_altered_b_signature_aborts(self) -> None:
        original = replay.read_zone

        def altered(path: Path):
            groups, signatures, keys = original(path)
            if "S6" in path.parts and "B" in path.parts:
                signatures = copy.deepcopy(signatures)
                signature = bytearray(signatures[0]["signature"])
                signature[0] ^= 1
                signatures[0]["signature"] = bytes(signature)
            return groups, signatures, keys

        with patch.object(replay, "read_zone", side_effect=altered):
            verdict = replay.inspect_scenario(self.evidence_root, "S6", "I", "union.keys", self.now)
        self.assertEqual(verdict["verdict"], "ABORT")
        self.assertEqual(verdict["B"]["verified_signature_count"], 7)

    def test_missing_b_rrset_aborts(self) -> None:
        original = replay.read_zone

        def altered(path: Path):
            groups, signatures, keys = original(path)
            if "S6" in path.parts and "B" in path.parts:
                groups.pop(("www.lab.test.", "A"))
            return groups, signatures, keys

        with patch.object(replay, "read_zone", side_effect=altered):
            verdict = replay.inspect_scenario(self.evidence_root, "S6", "I", "union.keys", self.now)
        self.assertEqual(verdict["verdict"], "ABORT")
        self.assertTrue(any("missing signed RRset" in error for error in verdict["B"]["errors"]))

    def test_wrong_projection_aborts(self) -> None:
        original = replay.read_projection

        def altered(path: Path):
            keys = original(path)
            return keys[:-1] if path.name == "union.keys" else keys

        with patch.object(replay, "read_projection", side_effect=altered):
            verdict = replay.inspect_scenario(self.evidence_root, "S6", "I", "union.keys", self.now)
        self.assertEqual(verdict["verdict"], "ABORT")
        self.assertTrue(any("projection" in error for error in verdict["A"]["errors"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-root", type=Path, required=True)
    args = parser.parse_args()
    NativeZoneReplayControls.evidence_root = args.evidence_root
    unittest.main(argv=[sys.argv[0]], verbosity=2)
