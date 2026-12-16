#!/usr/bin/env python3
"""Generate synthetic M0 SQLite fixtures for ForensicDB Viewer.

Pure Python 3 standard library. Produces only fictional data:
  - wal_test.db (+ wal_test.db-wal, wal_test.db-shm) with uncheckpointed WAL rows
  - perf_1m.db with --rows messages plus 1000 kv_store rows
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import struct
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT_DIR = REPO_ROOT / "_work" / "m0_fixtures"
WAL_BASE_ROWS = 10
WAL_EXTRA_ROWS = 5
KV_ROWS = 1000
BATCH_SIZE = 10_000


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def remove_if_exists(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def generate_wal_fixture(work_dir: Path, out_dir: Path) -> None:
    for suffix in ("", "-wal", "-shm", "-journal"):
        remove_if_exists(work_dir / f"wal_test.db{suffix}")

    db_path = work_dir / "wal_test.db"
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA wal_autocheckpoint=0;")
        conn.execute(
            "CREATE TABLE events(id INTEGER PRIMARY KEY, label TEXT, ts_ms INTEGER)"
        )
        conn.execute("BEGIN")
        conn.executemany(
            "INSERT INTO events(id, label, ts_ms) VALUES (?, ?, ?)",
            [
                (i, f"synthetic-event-{i:03d}", 1_700_000_000_000 + i * 1000)
                for i in range(1, WAL_BASE_ROWS + 1)
            ],
        )
        conn.execute("COMMIT")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")

        # Rows 11..15 stay in the WAL and are never checkpointed.
        conn.execute("PRAGMA wal_autocheckpoint=0;")
        conn.execute("BEGIN")
        conn.executemany(
            "INSERT INTO events(id, label, ts_ms) VALUES (?, ?, ?)",
            [
                (i, f"synthetic-event-{i:03d}", 1_700_000_000_000 + i * 1000)
                for i in range(WAL_BASE_ROWS + 1, WAL_BASE_ROWS + WAL_EXTRA_ROWS + 1)
            ],
        )
        conn.execute("COMMIT")

        wal_path = work_dir / "wal_test.db-wal"
        shm_path = work_dir / "wal_test.db-shm"
        if not wal_path.exists() or wal_path.stat().st_size <= 0:
            raise RuntimeError("wal_test.db-wal missing or empty after commit")
        if not shm_path.exists():
            raise RuntimeError("wal_test.db-shm missing after commit")

        # Snapshot all three files while the writer connection is still open so
        # the WAL is not checkpointed by closing the connection.
        snapshot_dir = work_dir / "_wal_snapshot"
        snapshot_dir.mkdir()
        try:
            for suffix in ("", "-wal", "-shm"):
                shutil.copyfile(
                    work_dir / f"wal_test.db{suffix}",
                    snapshot_dir / f"wal_test.db{suffix}",
                )
        finally:
            conn.close()

        for suffix in ("", "-wal", "-shm"):
            shutil.move(
                str(snapshot_dir / f"wal_test.db{suffix}"),
                str(out_dir / f"wal_test.db{suffix}"),
            )
        shutil.rmtree(snapshot_dir)
    finally:
        try:
            conn.close()
        except sqlite3.Error:
            pass


def verify_wal_snapshot(out_dir: Path, scratch_dir: Path) -> None:
    """Verify the final snapshot without checkpointing the delivered files."""
    verify_dir = scratch_dir / "_wal_verify"
    if verify_dir.exists():
        shutil.rmtree(verify_dir)
    verify_dir.mkdir(parents=True)
    for suffix in ("", "-wal", "-shm"):
        shutil.copyfile(
            out_dir / f"wal_test.db{suffix}",
            verify_dir / f"wal_test.db{suffix}",
        )
    conn = sqlite3.connect(str(verify_dir / "wal_test.db"))
    try:
        total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        extra = conn.execute(
            "SELECT COUNT(*) FROM events WHERE id > ?", (WAL_BASE_ROWS,)
        ).fetchone()[0]
    finally:
        conn.close()
        shutil.rmtree(verify_dir, ignore_errors=True)
    expected_total = WAL_BASE_ROWS + WAL_EXTRA_ROWS
    if total != expected_total or extra != WAL_EXTRA_ROWS:
        raise RuntimeError(
            f"WAL snapshot verification failed: total={total}, extra={extra}"
        )


class SyntheticData:
    """Deterministic pseudo-random row source built from struct/hash logic."""

    def __init__(self) -> None:
        self.senders = [f"user{idx:03d}@example.invalid" for idx in range(64)]

    def message_row(self, row_id: int) -> tuple[int, str, str, int, bytes]:
        sender = self.senders[row_id % len(self.senders)]
        body = f"synthetic message body #{row_id} for forensic benchmark"
        ts_ms = 1_600_000_000_000 + row_id * 37
        payload_len = row_id % 24
        payload = struct.pack("<I", row_id) + bytes(
            ((row_id + i * 31) & 0xFF) for i in range(payload_len)
        )
        return (row_id, sender, body, ts_ms, payload)


def generate_perf_fixture(out_dir: Path, rows: int) -> None:
    db_path = out_dir / "perf_1m.db"
    for suffix in ("", "-wal", "-shm", "-journal"):
        remove_if_exists(Path(str(db_path) + suffix))

    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        conn.execute("PRAGMA synchronous=OFF;")
        conn.execute("PRAGMA journal_mode=OFF;")
        conn.execute(
            """
            CREATE TABLE messages(
                id INTEGER PRIMARY KEY,
                sender TEXT NOT NULL,
                body TEXT NOT NULL,
                ts_ms INTEGER NOT NULL,
                payload BLOB
            )
            """
        )
        conn.execute(
            "CREATE TABLE kv_store(k TEXT PRIMARY KEY, v TEXT NOT NULL) WITHOUT ROWID"
        )

        data = SyntheticData()
        conn.execute("BEGIN")
        batch: list[tuple[int, str, str, int, bytes]] = []
        for row_id in range(1, rows + 1):
            batch.append(data.message_row(row_id))
            if len(batch) >= BATCH_SIZE:
                conn.executemany(
                    "INSERT INTO messages(id, sender, body, ts_ms, payload) "
                    "VALUES (?, ?, ?, ?, ?)",
                    batch,
                )
                batch.clear()
        if batch:
            conn.executemany(
                "INSERT INTO messages(id, sender, body, ts_ms, payload) "
                "VALUES (?, ?, ?, ?, ?)",
                batch,
            )
        conn.executemany(
            "INSERT INTO kv_store(k, v) VALUES (?, ?)",
            [(f"key-{i:05d}", f"synthetic-value-{i:05d}") for i in range(KV_ROWS)],
        )
        conn.execute("COMMIT")

        conn.execute("PRAGMA journal_mode=DELETE;")
        conn.execute("CREATE INDEX idx_messages_ts ON messages(ts_ms, id);")
    finally:
        conn.close()


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate synthetic M0 SQLite fixtures (fictional data only)."
    )
    parser.add_argument(
        "--out-dir",
        default=str(DEFAULT_OUT_DIR),
        help="Output directory (default: <repo>/_work/m0_fixtures).",
    )
    parser.add_argument(
        "--rows",
        type=int,
        default=1_000_000,
        help="Number of messages rows in perf_1m.db (default: 1000000).",
    )
    args = parser.parse_args(argv)
    if args.rows < 1:
        parser.error("--rows must be >= 1")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    scratch_dir = out_dir / f".scratch_{os.getpid()}"
    if scratch_dir.exists():
        shutil.rmtree(scratch_dir)
    scratch_dir.mkdir(parents=True)

    try:
        generate_wal_fixture(scratch_dir, out_dir)
        verify_wal_snapshot(out_dir, scratch_dir)
        generate_perf_fixture(out_dir, args.rows)

        files = []
        for name in (
            "wal_test.db",
            "wal_test.db-wal",
            "wal_test.db-shm",
            "perf_1m.db",
        ):
            path = out_dir / name
            if not path.exists():
                raise RuntimeError(f"expected fixture missing: {path}")
            files.append(
                {
                    "path": str(path),
                    "name": name,
                    "size_bytes": path.stat().st_size,
                    "sha256": sha256_file(path),
                }
            )

        # Read-only sanity check of row counts (perf_1m.db is in DELETE mode).
        conn = sqlite3.connect(f"file:{out_dir / 'perf_1m.db'}?mode=ro", uri=True)
        try:
            message_rows = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
            kv_rows = conn.execute("SELECT COUNT(*) FROM kv_store").fetchone()[0]
            index_count = conn.execute(
                "SELECT COUNT(*) FROM sqlite_master "
                "WHERE type='index' AND name='idx_messages_ts'"
            ).fetchone()[0]
        finally:
            conn.close()
        if message_rows != args.rows or kv_rows != KV_ROWS or index_count != 1:
            raise RuntimeError(
                f"perf_1m.db verification failed: messages={message_rows}, "
                f"kv={kv_rows}, index={index_count}"
            )

        summary = {
            "out_dir": str(out_dir),
            "files": files,
            "row_counts": {
                "wal_test.events": WAL_BASE_ROWS + WAL_EXTRA_ROWS,
                "wal_test.wal_uncheckpointed_rows": WAL_EXTRA_ROWS,
                "perf_1m.messages": message_rows,
                "perf_1m.kv_store": kv_rows,
            },
            "wal_size_bytes": (out_dir / "wal_test.db-wal").stat().st_size,
        }
        print(json.dumps(summary, indent=2))
    finally:
        shutil.rmtree(scratch_dir, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
