"""Thread-safe SQLite metadata store with atomic download counter, quotas, and per-IP upload limits."""

import sqlite3
import threading
import time
from pathlib import Path


class QuotaExceededError(Exception):
    """Raised when per-IP upload rate or total disk storage quota is exceeded."""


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
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS files (
                    id TEXT PRIMARY KEY,
                    path TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    expires_at REAL NOT NULL,
                    max_dl INTEGER NOT NULL,
                    dl_count INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS upload_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip TEXT NOT NULL,
                    ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_upload_ip_ts ON upload_log(ip, ts);
                """
            )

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
        ts = time.time() if now is None else now
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                cutoff = ts - self.ip_window_seconds
                self.conn.execute("DELETE FROM upload_log WHERE ts < ?", (cutoff,))
                ip_cnt = self.conn.execute(
                    "SELECT COUNT(*) FROM upload_log WHERE ip = ? AND ts >= ?",
                    (client_ip, cutoff),
                ).fetchone()[0]
                if ip_cnt >= self.max_uploads_per_ip:
                    raise QuotaExceededError("Per-IP upload rate limit exceeded")

                total_bytes = self.conn.execute(
                    "SELECT COALESCE(SUM(size), 0) FROM files WHERE expires_at > ? AND dl_count < max_dl",
                    (ts,),
                ).fetchone()[0]
                if total_bytes + size > self.max_total_bytes:
                    raise QuotaExceededError("Total storage quota exceeded")

                self.conn.execute(
                    "INSERT INTO files (id, path, size, expires_at, max_dl, dl_count) VALUES (?, ?, ?, ?, ?, 0)",
                    (file_id, path, size, expires_at, max_dl),
                )
                self.conn.execute("INSERT INTO upload_log (ip, ts) VALUES (?, ?)", (client_ip, ts))
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

    def claim_download(self, file_id: str, now: float | None = None) -> tuple[bytes, bool] | None:
        """Atomically claim one download slot and read bytes; immediately delete expired or exhausted files."""
        ts = time.time() if now is None else now
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self.conn.execute(
                    """
                    UPDATE files
                    SET dl_count = dl_count + 1
                    WHERE id = ? AND dl_count < max_dl AND expires_at > ?
                    """,
                    (file_id, ts),
                )
                if cur.rowcount == 0:
                    # If the file exists but is expired/exhausted, delete its blob and row immediately (M2)
                    stale = self.conn.execute("SELECT path FROM files WHERE id = ?", (file_id,)).fetchone()
                    if stale is not None:
                        Path(stale["path"]).unlink(missing_ok=True)
                        self.conn.execute("DELETE FROM files WHERE id = ?", (file_id,))
                    self.conn.execute("COMMIT")
                    return None

                row = self.conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
                exhausted = int(row["dl_count"]) >= int(row["max_dl"])
                blob_path = Path(row["path"])
                payload = blob_path.read_bytes() if blob_path.exists() else None
                if exhausted or payload is None:
                    blob_path.unlink(missing_ok=True)
                    self.conn.execute("DELETE FROM files WHERE id = ?", (file_id,))
                self.conn.execute("COMMIT")
                if payload is None:
                    return None
                return payload, exhausted
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

    def sweep_expired(self, now: float | None = None) -> list[str]:
        ts = time.time() if now is None else now
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                rows = self.conn.execute(
                    "SELECT id, path FROM files WHERE expires_at <= ? OR dl_count >= max_dl",
                    (ts,),
                ).fetchall()
                deleted: list[str] = []
                for r in rows:
                    Path(r["path"]).unlink(missing_ok=True)
                    self.conn.execute("DELETE FROM files WHERE id = ?", (r["id"],))
                    deleted.append(str(r["id"]))
                self.conn.execute("COMMIT")
                return deleted
            except Exception:
                self.conn.execute("ROLLBACK")
                raise
