"""ClearScan entry point.

ClearScan.exe                      open the app
ClearScan.exe <file or folder>     open the app and scan it (also: drop a folder on the .exe)
ClearScan.exe --quick              open the app and run a Quick Scan
ClearScan.exe --tray               start without a window, if there is something to do
ClearScan.exe --selftest out.txt   check the build without opening a window
"""

from __future__ import annotations

import os
import sys
from pathlib import Path


def main() -> int:
    args = sys.argv[1:]
    if args[:1] == ["--selftest"]:
        from clearscan.selftest import run

        return run(Path(args[1] if len(args) > 1 else "selftest.txt"))

    from clearscan import paths
    from clearscan.ui.window import run_app

    # Absolute paths, because an open ClearScan window may have another working folder.
    return run_app([a if a.startswith("--") else paths.absolute(a) for a in args])


if __name__ == "__main__":
    sys.exit(main())
