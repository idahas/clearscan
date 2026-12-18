"""scan_history.log: one readable line per event."""

from __future__ import annotations

import threading
from datetime import datetime
from pathlib import Path


class History:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()

    def write(self, event: str, detail: str) -> None:
        # A file name can contain control characters; it must not be able to fake a log line.
        safe = "".join(c if c.isprintable() else "?" for c in detail)
        line = f"{datetime.now():%Y-%m-%d %H:%M:%S} | {event:<15} | {safe}\n"
        try:
            with self._lock, open(self.path, "a", encoding="utf-8", errors="replace") as log:
                log.write(line)
        except OSError:
            pass  # a full disk or a removed USB stick must not stop a warning or a clean-up

    def tail(self, lines: int = 1000) -> list[str]:
        try:
            text = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        return text.splitlines()[-lines:]
