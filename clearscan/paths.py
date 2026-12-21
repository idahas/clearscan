"""Where things live on disk, and which places are off limits."""

from __future__ import annotations

import ctypes
import os
import re
import sys
import tempfile
import uuid
from functools import lru_cache
from pathlib import Path

IS_WINDOWS = sys.platform == "win32"


def resource_dir() -> Path:
    """Read-only files shipped with the app (unpacked by PyInstaller when frozen)."""
    bundled = getattr(sys, "_MEIPASS", None)
    return Path(bundled) if bundled else Path(__file__).resolve().parent.parent


def app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def _writable(folder: Path) -> bool:
    try:
        folder.mkdir(parents=True, exist_ok=True)
        probe = folder / f".probe-{uuid.uuid4().hex}"
        probe.write_bytes(b"")
        probe.unlink()
        return True
    except OSError:
        return False


@lru_cache(maxsize=1)
def data_dir() -> Path:
    """ClearScan_Data next to the .exe, so the app stays portable.

    Falls back to the user profile when the .exe sits somewhere read-only.
    """
    override = os.environ.get("CLEARSCAN_DATA")
    if override:
        folder = Path(override)
        folder.mkdir(parents=True, exist_ok=True)
        return folder
    portable = app_dir() / "ClearScan_Data"
    if _writable(portable):
        return portable
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / ".local" / "share")
    fallback = Path(base) / "ClearScan"
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


# Control characters, and those that reverse text: "invoice\u202efdp.exe" looks like a .pdf.
_MISLEADING = re.compile(
    "[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]"
)


def shown(name: str) -> str:
    """A file name as it may be displayed or logged. Never use the result to open a file."""
    return _MISLEADING.sub("\ufffd", name)


def absolute(path: str | os.PathLike) -> str:
    """Like os.path.abspath, but that drops a dot or space at the end of a name. Windows does
    allow such names, so "good.exe." would be mistaken for the "good.exe" next to it."""
    text = os.fspath(path)
    if not IS_WINDOWS:
        return os.path.abspath(text)
    text = text.replace("/", "\\")
    if text[:8].upper() == "\\\\?\\UNC\\":
        text = "\\\\" + text[8:]
    elif text.startswith("\\\\?\\") and text[5:7] == ":\\":
        text = text[4:]
    drive, root, _ = os.path.splitroot(text)
    if not root:
        if drive:
            return os.path.abspath(text)  # "D:file", relative to the current folder on D:
        text = os.path.join(os.getcwd(), text)
    elif not drive:
        text = os.path.splitroot(os.getcwd())[0] + text
    return os.path.normpath(text)


def norm(path: str | os.PathLike) -> str:
    """One canonical spelling per path, for comparisons."""
    return os.path.normcase(absolute(path))


def io_path(path: str | os.PathLike) -> str:
    """Path to hand to the OS. With this prefix Windows takes it literally: more than 260
    characters, dots and spaces at the end and names like "nul" all work."""
    if not IS_WINDOWS:
        return os.fspath(path)
    text = absolute(path)
    if text.startswith(("\\\\?\\", "\\\\.\\")):
        return text
    return "\\\\?\\UNC\\" + text[2:] if text.startswith("\\\\") else "\\\\?\\" + text


def is_inside(path: str, folder: str) -> bool:
    """Both arguments must already be normalised with norm()."""
    return path == folder or path.startswith(folder.rstrip(os.sep) + os.sep)


_KNOWN_FOLDERS = {
    "Downloads": "374DE290-123F-4565-9164-39C4925E467B",
    "Desktop": "B4BFCC3A-DB2C-424C-B029-7FE99A87C641",
}


def known_folder(name: str) -> Path:
    """Ask Windows where a folder really is; OneDrive often moves the Desktop."""
    if IS_WINDOWS:
        guid = (ctypes.c_byte * 16).from_buffer_copy(uuid.UUID(_KNOWN_FOLDERS[name]).bytes_le)
        out = ctypes.c_wchar_p()
        result = ctypes.windll.shell32.SHGetKnownFolderPath(
            ctypes.byref(guid), 0, None, ctypes.byref(out)
        )
        try:
            if result == 0 and out.value:
                return Path(out.value)
        finally:
            ctypes.windll.ole32.CoTaskMemFree(out)
    return Path.home() / name


def quick_scan_targets() -> list[str]:
    places = [known_folder("Downloads"), known_folder("Desktop"), Path(tempfile.gettempdir())]
    return [os.path.realpath(p) for p in places if p.is_dir()]


def full_scan_targets() -> list[str]:
    """Every fixed local drive. Network and removable drives can be scanned as a custom folder."""
    if not IS_WINDOWS:
        return ["/"]
    kernel32 = ctypes.windll.kernel32
    mask = kernel32.GetLogicalDrives()
    drives = [f"{chr(65 + i)}:\\" for i in range(26) if mask >> i & 1]
    return [d for d in drives if kernel32.GetDriveTypeW(d) == 3]


@lru_cache(maxsize=1)
def windows_dir() -> str | None:
    root = os.environ.get("SystemRoot") if IS_WINDOWS else None
    return norm(root) if root else None


def in_system_dir(path: str) -> bool:
    """True for operating-system files, which ClearScan will report but never remove."""
    target = norm(path)
    root = windows_dir()
    if root:
        return is_inside(target, root) and not is_inside(target, os.path.join(root, "temp"))
    if not IS_WINDOWS:
        return any(is_inside(target, d) for d in ("/bin", "/sbin", "/usr", "/System", "/lib"))
    return False


def _identity(path: str) -> tuple[int, int] | None:
    try:
        info = os.stat(io_path(path))
    except OSError:
        return None
    return (info.st_dev, info.st_ino) if info.st_ino else None


def is_protected(path: str) -> bool:
    """Like in_system_dir, but also when the file is reached another way: through a junction, a
    "subst" drive or a share of this computer. Slower, so only used before removing something."""
    real = os.path.realpath(io_path(path))
    if in_system_dir(path) or in_system_dir(real):
        return True
    root = windows_dir()
    if not root:
        return False
    system, temp = _identity(root), _identity(os.path.join(root, "temp"))
    for start in (absolute(path), absolute(real)):
        folder = os.path.dirname(start)
        while True:
            if found := _identity(folder):
                if found == temp:
                    break
                if found == system:
                    return True
            if (above := os.path.dirname(folder)) == folder:
                break
            folder = above
    return False


def own_folders() -> list[str]:
    """The built-in rules, which would look suspicious to ClearScan itself. ClearScan_Data is
    scanned like any folder, apart from the files that Engine.own_file() recognises."""
    folders = [norm(resource_dir() / "data")]
    bundled = getattr(sys, "_MEIPASS", None)
    if bundled:
        folders += [norm(bundled), norm(os.path.realpath(bundled))]
    return folders
