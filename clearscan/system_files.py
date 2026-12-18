"""Tells the files of Windows from strangers that only hide in its folder.

Malware that got administrator rights likes to live in a made-up folder such as
C:\\Windows\\SystemHealth, because few people, and few tools, dare to remove anything there.

Every doubt counts as "part of Windows": leaving malware in place is bad, but removing a file that
Windows needs can keep the computer from starting.
"""

from __future__ import annotations

import ctypes
import os

from . import paths, signatures

# Windows builds or keeps unsigned programs here itself.
_WINDOWS_ONLY = (
    "assembly",
    "boot",
    "installer",
    "microsoft.net",
    "servicing",
    "softwaredistribution",
    "system32\\config",
    "system32\\driverstore",
    "winsxs",
)
# Printers, scanners and old programs keep unsigned libraries here, some of which Windows loads.
_SHARED = ("system32", "syswow64", "twain_32")
# Programs that are no drivers. Anything else in the folder may be data that Windows needs.
_PROGRAMS = {".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".wsf", ".hta"}
# NT SERVICE\TrustedInstaller, the only account that installs the files of Windows
_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"


def is_part_of_windows(path: str) -> bool:
    """Whether the file must be left alone. Reads the whole file, so only for single files."""
    return paths.is_protected(path) and not _is_stranger(path)


def _is_stranger(path: str) -> bool:
    root = paths.windows_dir()
    if not root:
        return False
    real = paths.norm(os.path.realpath(paths.io_path(path)))
    if not paths.is_inside(real, root):
        return False  # reached in some unusual way
    if any(paths.is_inside(real, os.path.join(root, folder)) for folder in _WINDOWS_ONLY):
        return False
    kind = os.path.splitext(real)[1].lower()
    if kind not in _PROGRAMS:
        return False
    if kind == ".dll" and any(paths.is_inside(real, os.path.join(root, f)) for f in _SHARED):
        return False
    owner = _owner(real)
    if not owner or owner == _INSTALLER:
        return False
    # "unknown" and "invalid" are not enough: Windows may simply be unable to check right now. It
    # also has to find the signature of a file that, like most of Windows, is only signed in a list.
    if signatures.check(os.path.join(root, "system32", "cmd.exe")).status != "valid":
        return False
    return signatures.check(real).status == "unsigned"


def _owner(path: str) -> str:
    """The account that owns the file, as a SID; "" if Windows does not say."""
    if not paths.IS_WINDOWS:
        return ""
    advapi = ctypes.WinDLL("advapi32.dll", use_last_error=True, winmode=0x800)
    kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
    pointer = ctypes.POINTER(ctypes.c_void_p)
    ask = advapi.GetNamedSecurityInfoW
    ask.argtypes = (
        ctypes.c_wchar_p, ctypes.c_int, ctypes.c_uint32, pointer, pointer, pointer, pointer, pointer,
    )  # fmt: skip
    ask.restype = ctypes.c_uint32
    as_text = advapi.ConvertSidToStringSidW
    as_text.argtypes, as_text.restype = (ctypes.c_void_p, pointer), ctypes.c_int
    kernel.LocalFree.argtypes, kernel.LocalFree.restype = (ctypes.c_void_p,), ctypes.c_void_p

    sid, descriptor, text = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
    is_file, owner_only = 1, 1  # SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION
    if ask(paths.io_path(path), is_file, owner_only, sid, None, None, None, descriptor):
        return ""
    try:
        if not as_text(sid, text):
            return ""
        try:
            return ctypes.wstring_at(text.value)
        finally:
            kernel.LocalFree(text)
    finally:
        kernel.LocalFree(descriptor)
