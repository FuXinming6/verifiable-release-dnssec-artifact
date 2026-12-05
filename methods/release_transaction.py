"""Crash-consistent content-addressed release transaction reference model."""

from __future__ import annotations

import hashlib
import json
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable

from .verifiable_release_v2 import atomic_write_json


class InjectedCrash(RuntimeError):
    pass


def artifact_id(candidate: dict[str, Any]) -> str:
    raw = json.dumps(candidate, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


class ReleaseStore:
    """Small durable state machine used to test the atomicity claim.

    Commit linearization point: atomic replacement of ``active.json``.
    Prepared candidate and journal records are immutable/content addressed.
    Recovery removes incomplete temporary files and classifies every transaction
    as committed or aborted; it never advances the active pointer.
    """

    def __init__(self, root: Path):
        self.root = Path(root)
        self.artifacts = self.root / "artifacts"
        self.transactions = self.root / "transactions"
        self.artifacts.mkdir(parents=True, exist_ok=True)
        self.transactions.mkdir(parents=True, exist_ok=True)

    @property
    def active_path(self) -> Path:
        return self.root / "active.json"

    def active(self) -> dict[str, Any] | None:
        if not self.active_path.exists():
            return None
        return json.loads(self.active_path.read_text(encoding="utf-8"))

    @contextmanager
    def writer_lock(self):
        """Take an OS-released exclusive single-writer lock.

        The lock is intentionally outside the transaction journal.  Windows
        byte-range locks and POSIX flock locks are released by the OS when the
        process terminates, so an injected process crash does not strand a
        permanent application-level lock.
        """
        lock_path = self.root / "writer.lock"
        handle = lock_path.open("a+b")
        if lock_path.stat().st_size == 0:
            handle.write(b"0")
            handle.flush()
        handle.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
            unlock = lambda: msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            unlock = lambda: fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        try:
            yield
        finally:
            handle.seek(0)
            unlock()
            handle.close()

    def _crash(self, point: str, crash_at: str | None) -> None:
        if point == crash_at:
            raise InjectedCrash(point)

    def publish(
        self,
        candidate: dict[str, Any],
        *,
        verify_candidate: Callable[[dict[str, Any]], bool],
        crash_at: str | None = None,
    ) -> dict[str, Any]:
        with self.writer_lock():
            return self._publish_locked(
                candidate,
                verify_candidate=verify_candidate,
                crash_at=crash_at,
            )

    def _publish_locked(
        self,
        candidate: dict[str, Any],
        *,
        verify_candidate: Callable[[dict[str, Any]], bool],
        crash_at: str | None = None,
    ) -> dict[str, Any]:
        cid = artifact_id(candidate)
        tx_path = self.transactions / f"{candidate['epoch']:020d}-{cid}.json"
        artifact_path = self.artifacts / f"{cid}.json"
        tx = {
            "epoch": candidate["epoch"],
            "candidate_id": cid,
            "state": "PREPARING",
        }
        atomic_write_json(tx_path, tx)
        self._crash("after_journal", crash_at)

        atomic_write_json(artifact_path, candidate)
        self._crash("after_artifact", crash_at)

        if not verify_candidate(candidate):
            tx["state"] = "ABORTED"
            tx["reason"] = "verification_failed"
            atomic_write_json(tx_path, tx)
            return tx

        tx["state"] = "VERIFIED"
        atomic_write_json(tx_path, tx)
        self._crash("after_verified", crash_at)

        current = self.active()
        if current is not None and candidate["epoch"] <= current["epoch"]:
            tx["state"] = "ABORTED"
            tx["reason"] = "non_monotonic_epoch"
            atomic_write_json(tx_path, tx)
            return tx

        pointer = {
            "epoch": candidate["epoch"],
            "candidate_id": cid,
            "artifact": artifact_path.name,
        }
        temp = self.active_path.with_suffix(".json.tmp")
        temp.write_text(json.dumps(pointer, sort_keys=True), encoding="utf-8")
        with temp.open("r+b") as handle:
            handle.flush()
            os.fsync(handle.fileno())
        self._crash("after_pointer_temp", crash_at)
        os.replace(temp, self.active_path)
        self._crash("after_pointer_replace", crash_at)

        tx["state"] = "COMMITTED"
        atomic_write_json(tx_path, tx)
        self._crash("after_commit_record", crash_at)
        return tx

    def recover(self) -> dict[str, int]:
        for temp in self.root.rglob("*.tmp"):
            temp.unlink(missing_ok=True)
        active = self.active()
        counts = {"committed": 0, "aborted": 0, "repaired": 0}
        for tx_path in self.transactions.glob("*.json"):
            tx = json.loads(tx_path.read_text(encoding="utf-8"))
            matches_active = (
                active is not None
                and active["epoch"] == tx["epoch"]
                and active["candidate_id"] == tx["candidate_id"]
            )
            if matches_active:
                counts["committed"] += 1
                if tx["state"] != "COMMITTED":
                    tx["state"] = "COMMITTED"
                    tx["recovered"] = True
                    atomic_write_json(tx_path, tx)
                    counts["repaired"] += 1
            elif tx["state"] not in ("COMMITTED", "ABORTED"):
                tx["state"] = "ABORTED"
                tx["reason"] = "recovery_before_linearization"
                atomic_write_json(tx_path, tx)
                counts["aborted"] += 1
                counts["repaired"] += 1
            elif tx["state"] == "ABORTED":
                counts["aborted"] += 1
        return counts

