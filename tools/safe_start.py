"""Built into ClearScan.exe with --runtime-hook, which makes it run before everything else.
(PyInstaller's own start-up code already loads Qt, so main.py would be too late.)"""

import os
import sys

# Libraries that ClearScan or Qt load and that Windows does not itself protect.
SYSTEM_LIBRARIES = """
    authz bcrypt bcryptprimitives crypt32 cryptbase cryptsp d3d11 d3d12 d3d9 dnsapi dwmapi dwrite
    dxgi icuuc iphlpapi mpr mscms mswsock ncrypt netapi32 netutils profapi propsys secur32 srvcli
    sspicli textshaping uiautomationcore userenv uxtheme version winhttp winmm wintrust
    wtsapi32
"""


def use_windows_libraries() -> None:
    """Windows looks for libraries next to the .exe first, so in a Downloads folder a planted
    "dwmapi.dll" would run inside ClearScan. A library that is loaded already is not looked for
    again, so load the real ones before anything else does."""
    import ctypes

    ctypes.windll.kernel32.SetDefaultDllDirectories(0x800 | 0x400)  # System32, our own files
    nearby = [f[:-4] for f in os.listdir(os.path.dirname(sys.executable)) if f[-4:].lower() == ".dll"]
    for name in SYSTEM_LIBRARIES.split() + nearby:
        try:
            ctypes.WinDLL(f"{name}.dll", winmode=0x800)  # from System32 only
        except OSError:
            pass  # this Windows version does not have it


if sys.platform == "win32":
    use_windows_libraries()
