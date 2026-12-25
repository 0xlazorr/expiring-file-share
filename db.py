"""Thread-safe SQLite metadata store with explicit FileState FSM, atomic download slots, and quotas."""

import os
import secrets
import sqlite3
import threading
import time
from enum import Enum
from pathlib import Path


class QuotaExceededError(Exception):
    """Raised when per-IP upload rate or total disk storage quota is exceeded."""


class FileState(Enum):
    ACTIVE = "ACTIVE"
    EXHAUSTED = "EXHAUSTED"
    EXPIRED = "EXPIRED"
    DELETED = "DELETED"


FILE_TRANSITIONS: dict[FileState, frozenset[FileState]] = {
    FileState.ACTIVE: frozenset({FileState.ACTIVE, FileState.EXHAUSTED, FileState.EXPIRED, FileState.DELETED}),
    FileState.EXHAUSTED: frozenset({FileState.DELETED}),
    FileState.EXPIRED: frozenset({FileState.DELETED}),
    FileState.DELETED: frozenset({FileState.DELETED}),
}


def _validate_transition(current: FileState, target: FileState) -> None:
    if target not in FILE_TRANSITIONS[current]:
        raise RuntimeError(f"Illegal FileState transition: {current.value} -> {target.value}")


class FileDB:
    def __init__(
        self,
        db_path: str | Path,
        max_total_bytes: int = 100 * 1024 * 1024,
        max_uploads_per_ip: int = 30,
        ip_window_seconds: float = 3600.0,
    ) -> None:
        self.db_path = str(db_path)
        self.max_total_bytes = max_total_bytes
        self.max_uploads_per_ip = max_uploads_per_ip
        self.ip_window_seconds = ip_window_seconds
        self._lock = threading.RLock()
        self._closed = False
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.execute("PRAGMA busy_timeout = 5000")
            if self.db_path != ":memory:":
                self.conn.execute("PRAGMA journal_mode = WAL")
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS files (
                    id TEXT PRIMARY KEY,
                    path TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    expires_at REAL NOT NULL,
                    max_dl INTEGER NOT NULL,
                    dl_count INTEGER NOT NULL DEFAULT 0,
                    state TEXT NOT NULL DEFAULT 'ACTIVE'
                );
                CREATE TABLE IF NOT EXISTS upload_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip TEXT NOT NULL,
                    ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_upload_ip_ts ON upload_log(ip, ts);
                """
            )
            cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(files)").fetchall()}
            if "state" not in cols:
                self.conn.execute("ALTER TABLE files ADD COLUMN state TEXT NOT NULL DEFAULT 'ACTIVE'")

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self.conn.close()

    def _collect_and_delete_stale_locked(self, ts: float) -> list[tuple[str, Path]]:
        """Must be called inside an active BEGIN IMMEDIATE transaction."""
        rows = self.conn.execute(
            "SELECT id, path, expires_at, dl_count, max_dl, state FROM files "
            "WHERE expires_at <= ? OR dl_count >= max_dl OR state != ?",
            (ts, FileState.ACTIVE.value),
        ).fetchall()
        removed: list[tuple[str, Path]] = []
        for r in rows:
            current = FileState(r["state"])
            if current is FileState.ACTIVE:
                intermediate = FileState.EXHAUSTED if int(r["dl_count"]) >= int(r["max_dl"]) else FileState.EXPIRED
                _validate_transition(current, intermediate)
                _validate_transition(intermediate, FileState.DELETED)
            else:
                _validate_transition(current, FileState.DELETED)
            self.conn.execute("DELETE FROM files WHERE id = ?", (r["id"],))
            removed.append((str(r["id"]), Path(r["path"])))
        return removed

    def add(
        self,
        file_id: str,
        path: str,
        size: int,
        expires_at: float,
        max_dl: int,
        client_ip: str = "127.0.0.1",
        now: float | None = None,
    ) -> None:
        if max_dl <= 0:
            raise ValueError("max_dl must be positive")
        if size < 0:
            raise ValueError("size must be non-negative")
        ts = time.time() if now is None else now
        stale_paths: list[Path] = []
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                stale = self._collect_and_delete_stale_locked(ts)
                stale_paths = [p for _, p in stale]

                cutoff = ts - self.ip_window_seconds
                self.conn.execute("DELETE FROM upload_log WHERE ts < ?", (cutoff,))
                ip_cnt = self.conn.execute(
                    "SELECT COUNT(*) FROM upload_log WHERE ip = ? AND ts >= ?",
                    (client_ip, cutoff),
                ).fetchone()[0]
                if ip_cnt >= self.max_uploads_per_ip:
                    self.conn.execute("COMMIT")
                    raise QuotaExceededError("Per-IP upload rate limit exceeded")

                total_bytes = self.conn.execute(
                    "SELECT COALESCE(SUM(size), 0) FROM files "
                    "WHERE state = ? AND expires_at > ? AND dl_count < max_dl",
                    (FileState.ACTIVE.value, ts),
                ).fetchone()[0]
                if total_bytes + size > self.max_total_bytes:
                    self.conn.execute("COMMIT")
                    raise QuotaExceededError("Total storage quota exceeded")

                self.conn.execute(
                    "INSERT INTO files (id, path, size, expires_at, max_dl, dl_count, state) "
                    "VALUES (?, ?, ?, ?, ?, 0, ?)",
                    (file_id, path, size, expires_at, max_dl, FileState.ACTIVE.value),
                )
                self.conn.execute("INSERT INTO upload_log (ip, ts) VALUES (?, ?)", (client_ip, ts))
                self.conn.execute("COMMIT")
            except QuotaExceededError:
                # Stale rows were already committed cleanly; unlink their files below.
                raise
            except Exception:
                self.conn.execute("ROLLBACK")
                stale_paths = []
                raise
            finally:
                for p in stale_paths:
                    p.unlink(missing_ok=True)

    def get_state(self, file_id: str) -> FileState | None:
        with self._lock:
            row = self.conn.execute("SELECT state FROM files WHERE id = ?", (file_id,)).fetchone()
            return FileState(row["state"]) if row is not None else None

    def claim_download(self, file_id: str, now: float | None = None) -> tuple[bytes, bool] | None:
        """Atomically claim one download slot under lock, snapshot path via rename/hardlink, and read outside lock."""
        ts = time.time() if now is None else now
        claimed_temp_path: Path | None = None
        stale_unlink_path: Path | None = None
        exhausted = False

        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self.conn.execute(
                    """
                    UPDATE files
                    SET dl_count = dl_count + 1
                    WHERE id = ? AND state = ? AND dl_count < max_dl AND expires_at > ?
                    """,
                    (file_id, FileState.ACTIVE.value, ts),
                )
                if cur.rowcount == 0:
                    stale = self.conn.execute(
                        "SELECT path, dl_count, max_dl, state FROM files WHERE id = ?",
                        (file_id,),
                    ).fetchone()
                    if stale is not None:
                        current = FileState(stale["state"])
                        if current is FileState.ACTIVE:
                            next_state = (
                                FileState.EXHAUSTED
                                if int(stale["dl_count"]) >= int(stale["max_dl"])
                                else FileState.EXPIRED
                            )
                            _validate_transition(current, next_state)
                            _validate_transition(next_state, FileState.DELETED)
                        else:
                            _validate_transition(current, FileState.DELETED)
                        stale_unlink_path = Path(stale["path"])
                        self.conn.execute("DELETE FROM files WHERE id = ?", (file_id,))
                    self.conn.execute("COMMIT")
                else:
                    row = self.conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
                    current = FileState(row["state"])
                    exhausted = int(row["dl_count"]) >= int(row["max_dl"])
                    blob_path = Path(row["path"])
                    tmp_claim = blob_path.with_name(f".claim_{file_id}_{secrets.token_hex(8)}")

                    if exhausted:
                        _validate_transition(current, FileState.EXHAUSTED)
                        self.conn.execute(
                            "UPDATE files SET state = ? WHERE id = ?",
                            (FileState.EXHAUSTED.value, file_id),
                        )
                        if blob_path.exists():
                            os.replace(blob_path, tmp_claim)
                            claimed_temp_path = tmp_claim
                        _validate_transition(FileState.EXHAUSTED, FileState.DELETED)
                        self.conn.execute("DELETE FROM files WHERE id = ?", (file_id,))
                    else:
                        _validate_transition(current, FileState.ACTIVE)
                        if blob_path.exists():
                            os.link(blob_path, tmp_claim)
                            claimed_temp_path = tmp_claim
                        else:
                            _validate_transition(current, FileState.DELETED)
                            self.conn.execute("DELETE FROM files WHERE id = ?", (file_id,))

                    self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

        if stale_unlink_path is not None:
            stale_unlink_path.unlink(missing_ok=True)
            return None

        if claimed_temp_path is None:
            return None

        try:
            payload = claimed_temp_path.read_bytes()
            return payload, exhausted
        finally:
            claimed_temp_path.unlink(missing_ok=True)

    def sweep_expired(self, now: float | None = None) -> list[str]:
        ts = time.time() if now is None else now
        deleted_entries: list[tuple[str, Path]] = []
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                deleted_entries = self._collect_and_delete_stale_locked(ts)
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

        deleted_ids: list[str] = []
        for fid, blob_path in deleted_entries:
            blob_path.unlink(missing_ok=True)
            deleted_ids.append(fid)
        return deleted_ids
