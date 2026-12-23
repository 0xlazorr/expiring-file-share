"""Background sweeper thread removing expired file-share blobs."""

import threading
from db import FileDB


class ExpirySweeper:
    def __init__(self, db: FileDB, interval_seconds: float = 15.0) -> None:
        self.db = db
        self.interval_seconds = interval_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.wait(self.interval_seconds):
            self.db.sweep_expired()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
