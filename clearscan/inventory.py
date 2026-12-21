"""Lists the files behind programs that start with Windows and programs running now.

This only looks. It never changes, stops or disables anything, and it skips whatever cannot be
read without administrator rights.

Finding the startup entries is easy; working out which files their command lines use is not.
files_in_command() does that part and gets everything it needs as arguments, so it can be tested.
"""

from __future__ import annotations

import ctypes
import hashlib
import ntpath
import os
import re
import stat
import struct
import subprocess
import tempfile
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from ctypes import wintypes
from dataclasses import dataclass, field
from functools import lru_cache
from urllib.parse import unquote
from xml.etree import ElementTree

from . import paths

try:
    import winreg
except ImportError:  # not on Windows
    winreg = None


@dataclass(frozen=True)
class Item:
    path: str  # absolute path of an existing file
    where: str  # plain English, for the user


@dataclass(frozen=True)
class Entry:
    """One thing that starts by itself, before its files have been looked up."""

    command: str
    where: str
    folder: str = ""  # working folder, if the entry has one
    # How to find the entry again, for cleanup.py. The first text says what the others are:
    # "registry", hive, view, key, value name; "shortcut", path, SHA-256; "file", path;
    # "task", full name, number of actions, SHA-256. Empty for what ClearScan never changes.
    place: tuple[str, ...] = field(default=(), compare=False)


def startup_items() -> list[Item]:
    if not paths.IS_WINDOWS:
        return []
    files_of = file_finder(_is_file)
    return _merge((path, entry.where) for entry in startup_entries() for path in files_of(entry))


def startup_entries() -> Iterator[Entry]:
    for source in (_run_keys, _startup_folders, _winlogon, _services, _debuggers, _tasks):
        yield from _until_error(source)


def environment() -> dict[str, str]:
    return {name.upper(): value for name, value in os.environ.items()}


def file_finder(is_file: Callable[[str], bool]) -> Callable[[Entry], list[str]]:
    """Looks up the files of one entry after another. Remembers what is_file said."""
    env = environment()
    search = _search_folders(env)
    is_file = lru_cache(maxsize=None)(is_file)

    def files_of(entry: Entry) -> list[str]:
        folders = [_expand(entry.folder, env), *search] if entry.folder else search
        try:
            return files_in_command(entry.command, env, is_file, folders)
        except (OSError, ValueError):
            return []  # one odd entry must not hide the others

    return files_of


def running_programs() -> list[Item]:
    if not paths.IS_WINDOWS:
        return []
    return _merge((path, "Running now") for path in _until_error(_process_files) if _is_file(path))


def _until_error(source: Callable[[], Iterable]) -> Iterator:
    """Whatever a source can deliver. A source that breaks must not take the others down."""
    try:
        yield from source()
    except Exception:  # noqa: BLE001 - callers are promised a list, never an error
        return


def _merge(found: Iterable[tuple[str, str]]) -> list[Item]:
    """One item per file, with every distinct reason it was found."""
    real: dict[str, str] = {}
    reasons: dict[str, tuple[str, list[str]]] = {}
    for path, where in found:
        if path not in real:
            real[path] = real_path(path)
        _, wheres = reasons.setdefault(paths.norm(real[path]), (real[path], []))
        if where not in wheres:
            wheres.append(where)
    return [Item(path, _join(wheres)) for path, wheres in reasons.values()]


def real_path(path: str) -> str:
    """The scanner does not follow links, so give it the file they lead to."""
    target = os.path.realpath(path)
    return target[4:] if target.startswith("\\\\?\\") else target


def _join(wheres: list[str], limit: int = 3) -> str:
    text = "; ".join(wheres[:limit])
    extra = len(wheres) - limit  # svchost.exe alone runs dozens of services
    return f"{text}; and {extra} more" if extra > 0 else text


# ------------------------------------------------------------------ command lines

# Programs that run other files. Malware is then in the argument, not in the program.
HOSTS = re.compile(
    r"(powershell|pwsh|cmd|[wc]script|mshta|rundll32|regsvr32|regsvcs|regasm|installutil|msbuild"
    r"|msiexec|explorer|conhost|forfiles|pcalua|schtasks|wmic|hh|control|bash|sh|wsl"
    r"|python[\w.]*|pyw?|node|deno|bun|javaw?|perl|ruby|php[\w-]*|autohotkey\w*|autoit\w*)"
    r"(\.exe)?",
    re.IGNORECASE,
)
VARIABLE = re.compile(r"%([^%]+)%|\$env:(\w+)|\$\{env:([^}]+)\}", re.IGNORECASE)
DRIVE = re.compile(r"(?:(?<![A-Za-z])|(?<=/[ckCK]))[A-Za-z]:[\\/]")  # also cmd /cC:\x.exe
ENDS = re.compile(r"[\s\"',;&|()<>=]|$")  # where a file name may end
ADDED = (".exe", ".com", ".bat", ".cmd", ".dll")  # endings people leave out

# Keep a deliberately absurd command line from stalling the scan.
LONGEST_NAME = 400
MOST_NAMES = 200


def files_in_command(
    command: str,
    env: Mapping[str, str],  # names in capitals
    is_file: Callable[[str], bool],
    search: Sequence[str],  # folders to look in for names without a full path
) -> list[str]:
    """The existing files a command line uses: the program, and for hosts such as powershell
    or rundll32 also the scripts and DLLs named in the arguments."""
    text = _expand(command, env)

    def find(name: str) -> str | None:
        return _find(name, is_file, search)

    if text.startswith('"'):
        name, _, rest = text[1:].partition('"')
        program = find(name)
    else:
        program, end = _grow(text, 0, find)
        if program is None:
            end = ENDS.search(text).start()
        name, rest = text[:end], text[end:]
    files = [program]
    if HOSTS.fullmatch(ntpath.basename(program or name)):
        files += _files_in_arguments(rest, find)
    return list({ntpath.normcase(f): f for f in files if f}.values())


def _expand(text: str, env: Mapping[str, str]) -> str:
    """Fill in variables, and turn the kernel's spellings of a path into ordinary ones."""

    def value(match: re.Match) -> str:
        name = match[1] or match[2] or match[3]
        return env.get(name.upper(), match[0])

    text = VARIABLE.sub(value, text)
    text = text.replace("\\??\\", "").replace("\\\\?\\", "")
    root = env.get("SYSTEMROOT", "C:\\Windows")
    return re.sub(r"(?i)(?<![\w:.])\\SystemRoot(?=\\)", lambda _: root, text).strip()


def _find(name: str, is_file: Callable[[str], bool], search: Sequence[str]) -> str | None:
    name = name.strip()
    if not name:
        return None
    if ntpath.splitext(name)[1]:
        spellings = [name, name + ".exe"]
    else:
        spellings = [*(name + ending for ending in ADDED), name]
    for folder in [""] if DRIVE.match(name) else search:
        for spelling in spellings:
            path = ntpath.normpath(ntpath.join(folder, spelling))
            # Only local drive paths: looking at \\server\share would contact that server.
            if DRIVE.match(path) and is_file(path):
                return path
    return None


def _grow(text: str, start: int, find: Callable[[str], str | None]) -> tuple[str | None, int]:
    """Find an unquoted path that may contain spaces. Like Windows, try the shortest first:
    C:\\Program, then C:\\Program Files\\App\\run.exe."""
    for end in ENDS.finditer(text, start, start + LONGEST_NAME):
        name = text[start : end.start()]
        if found := find(name):
            return found, end.start()
        if "\\" not in name and "/" not in name:
            break  # a bare name has no spaces in it unless it is quoted
    return None, start


def _files_in_arguments(text: str, find: Callable[[str], str | None]) -> Iterator[str | None]:
    # Full paths, wherever they are: quoted or not, after "-File ", "/i:" or "file:///".
    for drive in list(DRIVE.finditer(text))[:MOST_NAMES]:
        yield _grow(text, drive.start(), find)[0]
    # Names without a folder. Quoted ones may contain spaces.
    names = [a or b for a, b in re.findall(r"\"([^\"]+)\"|'([^']+)'", text)]
    names += ENDS.split(text)
    for name in list(dict.fromkeys(names))[:MOST_NAMES]:
        if name and name[0] not in "-/" and not DRIVE.search(name):
            yield find(name)


def _search_folders(env: Mapping[str, str]) -> list[str]:
    root = env.get("SYSTEMROOT", "C:\\Windows")
    folders = [ntpath.join(root, "System32"), root, *env.get("PATH", "").split(";")]
    return list(dict.fromkeys(f.strip('" ') for f in folders if f.strip('" ')))


def _is_file(path: str) -> bool:
    if _is_network_drive(path[:1].upper()):
        return False
    try:
        info = os.stat(paths.io_path(path))
    except (OSError, ValueError):
        return False
    # Windows Store shortcuts look like empty programs and cannot be opened.
    store_alias = getattr(info, "st_reparse_tag", 0) == stat.IO_REPARSE_TAG_APPEXECLINK
    return stat.S_ISREG(info.st_mode) and not store_alias


@lru_cache(maxsize=None)
def _is_network_drive(letter: str) -> bool:
    return ctypes.windll.kernel32.GetDriveTypeW(f"{letter}:\\") == 4


# ----------------------------------------------------------------------- registry

CURRENT_VERSION = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion"
NT_VERSION = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"
SERVICES = "SYSTEM\\CurrentControlSet\\Services"
USER, MACHINE = "HKEY_CURRENT_USER", "HKEY_LOCAL_MACHINE"
VIEWS = (0x0100, 0x0200)  # the 64-bit and the 32-bit half of the registry
RUN_KEYS = tuple(f"{CURRENT_VERSION}\\{n}" for n in ("Run", "RunOnce", "Policies\\Explorer\\Run"))
BASE = ""  # the tests put a throw-away key of the current user here, to stay off the real ones


def open_key(hive: str, key: str, view: int, access: int = 0x20019, create: bool = False):
    """The only way to the registry for this module and cleanup.py. 0x20019 is KEY_READ."""
    root = getattr(winreg, hive)
    if BASE:
        root = winreg.HKEY_CURRENT_USER
        key = f"{BASE}{hive}{'' if hive == USER else view}\\{key}"
    return (winreg.CreateKeyEx if create else winreg.OpenKey)(root, key, 0, access | view)


def _values(hive: str, key: str, view: int = VIEWS[0]) -> list[tuple[str, object]]:
    values = []
    try:
        with open_key(hive, key, view) as handle:
            while True:
                name, value, _ = winreg.EnumValue(handle, len(values))
                values.append((name, value))
    except OSError:  # no such key, not allowed, or simply the end of the list
        return values


def _subkeys(hive: str, key: str, view: int = VIEWS[0]) -> list[str]:
    names = []
    try:
        with open_key(hive, key, view) as handle:
            while True:
                names.append(winreg.EnumKey(handle, len(names)))
    except OSError:
        return names


def _texts(hive: str, key: str, view: int = VIEWS[0]) -> dict[str, str]:
    """The text values of a key, with names in small letters."""
    return {n.lower(): v for n, v in _values(hive, key, view) if isinstance(v, str)}


def _run_keys() -> Iterator[Entry]:
    for hive in (USER, MACHINE):
        for view in VIEWS:
            for key in RUN_KEYS:
                where = f"Starts with Windows (registry: {key.rpartition('\\')[2]})"
                for name, value in _values(hive, key, view):
                    if isinstance(value, str):
                        place = ("registry", hive, str(view), key, name)
                        # without the RunOnce option marks
                        yield Entry(value.lstrip("!*"), where, place=place)


def _winlogon() -> Iterator[Entry]:
    for hive in (USER, MACHINE):
        for view in VIEWS:
            values = _texts(hive, f"{NT_VERSION}\\Winlogon", view)
            for name in ("Shell", "Userinit"):
                for command in values.get(name.lower(), "").split(","):
                    yield Entry(command, f"Starts when you sign in (Winlogon {name})")


def _debuggers() -> Iterator[Entry]:
    """A "debugger" set for a program runs in place of that program."""
    key = f"{NT_VERSION}\\Image File Execution Options"
    for view in VIEWS:
        for program in _subkeys(MACHINE, key, view):
            if command := _texts(MACHINE, f"{key}\\{program}", view).get("debugger"):
                yield Entry(command, f"Runs in place of {program} (debugger setting)")


def _services() -> Iterator[Entry]:
    for name in _subkeys(MACHINE, SERVICES):
        key = f"{SERVICES}\\{name}"
        values = {n.lower(): v for n, v in _values(MACHINE, key)}
        if values.get("start") not in (0, 1, 2):  # boot, system, automatic
            continue
        driver = values.get("type") in (1, 2)
        title = values.get("displayname")
        if not isinstance(title, str) or not title or title.startswith("@"):
            title = name  # "@file.dll,-100" points to a translated name
        where = f"Windows {'driver' if driver else 'service'} {title}"
        command = values.get("imagepath")
        if not command and driver:
            command = f"System32\\drivers\\{name}.sys"  # what Windows assumes
        # Services inside svchost.exe name their real code in ServiceDll.
        libraries = [_texts(MACHINE, k).get("servicedll") for k in (key, f"{key}\\Parameters")]
        for text in (command, *libraries):
            if isinstance(text, str):
                yield Entry(text, where)


# ---------------------------------------------------------------- startup folders


IN_STARTUP_FOLDER = "Starts with Windows (Startup folder)"


def startup_dirs() -> list[str]:
    """The Startup folder of this user and the one for all users."""
    env = environment()
    found = []
    usual = "Microsoft\\Windows\\Start Menu\\Programs\\Startup"
    for hive, value, fallback in (
        (USER, "startup", f"%APPDATA%\\{usual}"),
        (MACHINE, "common startup", f"%PROGRAMDATA%\\{usual}"),
    ):
        # The registry decides which folder Windows really uses.
        chosen = _texts(hive, f"{CURRENT_VERSION}\\Explorer\\User Shell Folders").get(value)
        found.append(paths.absolute(_expand(chosen or fallback, env)))
    return found


def _startup_files() -> Iterator[str]:
    for folder in startup_dirs():
        try:
            names = os.listdir(folder)
        except OSError:
            continue
        yield from (os.path.join(folder, n) for n in names if n.lower() != "desktop.ini")


def _read_start(path: str) -> tuple[bytes, tuple[str, ...]]:
    """A small file from a Startup folder, and its place for Entry."""
    with open(path, "rb") as file:
        data = file.read(1024 * 1024)
    return data, ("shortcut", path, hashlib.sha256(data).hexdigest())


def _startup_folders() -> Iterator[Entry]:
    for path in _startup_files():
        yield Entry(f'"{path}"', IN_STARTUP_FOLDER, place=("file", path))
        if path.lower().endswith(".lnk"):
            try:
                data, place = _read_start(path)
                target, arguments, start_in = read_shortcut(data)
            except (OSError, ValueError):
                continue
            if target.startswith("."):  # only known relative to the shortcut itself
                target = os.path.join(os.path.dirname(path), target)
            yield Entry(f'"{target}" {arguments}', IN_STARTUP_FOLDER, start_in, place)


def internet_shortcuts() -> Iterator[Entry]:
    """.url files in the Startup folders that open a file on this computer, not a web page.
    Only for cleanup.py; startup_items() does not look into them."""
    for path in _startup_files():
        if not path.lower().endswith(".url"):
            continue
        try:
            data, place = _read_start(path)
        except OSError:
            continue
        wide = data.startswith(b"\xff\xfe")
        text = data.decode("utf-16" if wide else "mbcs", "replace")
        if address := re.search(r"(?im)^\s*URL\s*=\s*\"?(?:file:/*)?([a-z][:|][^\r\n\"]+)", text):
            target = unquote(address[1]).strip().replace("|", ":", 1)
            yield Entry(f'"{target}"', IN_STARTUP_FOLDER, place=place)


def read_shortcut(data: bytes) -> tuple[str, str, str]:
    """Target, arguments and working folder of a .lnk file (format: MS-SHLLINK)."""
    try:
        return _read_shortcut(data)
    except (struct.error, IndexError) as exc:
        raise ValueError("damaged shortcut") from exc


def _read_shortcut(data: bytes) -> tuple[str, str, str]:
    size, flags = struct.unpack_from("<I16xI", data)
    if size != 0x4C:
        raise ValueError("not a shortcut")
    at = size
    if flags & 0x01:  # list of shell items, not needed
        at += 2 + struct.unpack_from("<H", data, at)[0]
    target = ""
    if flags & 0x02:  # where the file was when the shortcut was made
        length, header, kind, _, base, _, rest = struct.unpack_from("<7I", data, at)
        if kind & 1 and header >= 0x24:
            wide_base, wide_rest = struct.unpack_from("<2I", data, at + 0x1C)
            target = _wide(data, at + wide_base) + _wide(data, at + wide_rest)
        elif kind & 1:
            target = _narrow(data, at + base) + _narrow(data, at + rest)
        at += length
    texts = {}
    for flag in (0x04, 0x08, 0x10, 0x20, 0x40):  # name, relative path, folder, arguments, icon
        if flags & flag:
            width = 2 if flags & 0x80 else 1
            end = at + 2 + width * struct.unpack_from("<H", data, at)[0]
            encoding = "utf-16-le" if width == 2 else "mbcs"
            texts[flag] = data[at + 2 : end].decode(encoding, "replace")
            at = end
    while at + 8 <= len(data):  # extra blocks
        length, signature = struct.unpack_from("<2I", data, at)
        if length < 8:
            break
        if signature == 0xA0000001:  # target written with variables, such as %APPDATA%\x.exe
            target = _wide(data, at + 8 + 260) or target
        at += length
    return target or texts.get(0x08, ""), texts.get(0x20, ""), texts.get(0x10, "")


def _narrow(data: bytes, at: int) -> str:
    return data[at : data.index(b"\0", at)].decode("mbcs", "replace")


def _wide(data: bytes, at: int) -> str:
    end = at
    while data[end : end + 2] not in (b"\0\0", b""):
        end += 2
    return data[at:end].decode("utf-16-le", "replace")


# ---------------------------------------------------------------- scheduled tasks


def _tasks() -> Iterator[Entry]:
    yield from read_tasks(_task_list())


def system_program(name: str) -> str:
    folder = ctypes.create_unicode_buffer(260)
    ctypes.windll.kernel32.GetSystemDirectoryW(folder, len(folder))
    return os.path.join(folder.value, name)


def exact_task_list() -> str:
    """Every scheduled task this user may see, as XML, or "" if Windows does not say.

    schtasks writes in the character set of its console, and the usual one turns a Polish l
    into a plain l without a word. So the console is switched to UTF-8 first, which only a
    program inside it can do. The command line is fixed and names every program in full.
    """
    cmd, chcp, schtasks = map(system_program, ("cmd.exe", "chcp.com", "schtasks.exe"))
    # Into a file: after a timeout, a pipe would stay open as long as schtasks hangs.
    with tempfile.TemporaryFile() as output:
        try:
            subprocess.run(
                f'"{cmd}" /d /s /c ""{chcp}" 65001 >nul & "{schtasks}" /query /xml ONE"',
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.DEVNULL,
                timeout=20,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            output.seek(0)
            text = output.read().decode("utf-8")
        except (OSError, ValueError):
            return ""
    # Through a pipe or into a file, every line end gets one carriage return too many.
    return re.sub(r"\r+\n", "\n", text) if "<Task" in text else ""


def _task_list() -> str:
    if text := exact_task_list():
        return text
    result = subprocess.run(
        [system_program("schtasks.exe"), "/query", "/xml", "ONE"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=20,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    return result.stdout.decode("oem", "replace")


def task_definitions(xml: str) -> list[tuple[str, str]]:
    """Full name and XML of every task in a list."""
    # Taken apart by hand, so that one damaged task does not hide the rest. It also means a
    # document type, the only place where XML can pull in other files, never reaches the parser.
    return re.findall(r"<!-- (\\[^\r\n]*) -->\s*(<Task\b.*?</Task>)", xml, re.DOTALL)


def task_digest(definition: str) -> str:
    return hashlib.sha256(definition.encode("utf-8", "surrogatepass")).hexdigest()


def read_tasks(xml: str) -> Iterator[Entry]:
    for name, task in task_definitions(xml):
        where = f"Scheduled task {name.rpartition('\\')[2]}"
        try:
            root = ElementTree.fromstring(task)
        except ElementTree.ParseError:
            continue
        place = ("task", name, str(len(root.findall("{*}Actions/*"))), task_digest(task))
        for action in root.iterfind("{*}Actions/{*}Exec"):
            command = action.findtext("{*}Command", "").strip().strip('"')
            arguments = action.findtext("{*}Arguments", "")
            folder = action.findtext("{*}WorkingDirectory", "").strip().strip('"')
            yield Entry(f'"{command}" {arguments}', where, folder, place)
        for class_id in root.iterfind("{*}Actions/{*}ComHandler/{*}ClassId"):
            for command in _component_files((class_id.text or "").strip()):
                yield Entry(command, where)


def _component_files(class_id: str) -> Iterator[str]:
    """Some tasks name a registered component instead of a program."""
    for hive in (USER, MACHINE):
        for view in VIEWS:
            for kind in ("InprocServer32", "LocalServer32"):
                key = f"SOFTWARE\\Classes\\CLSID\\{class_id}\\{kind}"
                if command := _texts(hive, key, view).get(""):
                    yield command


# -------------------------------------------------------------- running programs


class _UnicodeString(ctypes.Structure):
    _fields_ = [
        ("length", wintypes.USHORT),
        ("maximum", wintypes.USHORT),
        ("buffer", ctypes.c_void_p),
    ]


class _ProcessImage(ctypes.Structure):
    _fields_ = [("pid", ctypes.c_void_p), ("name", _UnicodeString)]


@lru_cache(maxsize=1)
def _kernel32():
    dll = ctypes.WinDLL("kernel32")
    dll.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    dll.OpenProcess.restype = wintypes.HANDLE
    dll.CloseHandle.argtypes = [wintypes.HANDLE]
    dll.K32EnumProcesses.argtypes = [
        ctypes.POINTER(wintypes.DWORD),
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    dll.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    dll.QueryDosDeviceW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    return dll


def _process_files() -> Iterator[str]:
    devices = _devices()
    for pid in _process_ids():
        if path := _image_path(pid) or _protected_image_path(pid, devices):
            yield path


def _process_ids() -> list[int]:
    room = 4096
    while True:
        ids, used = (wintypes.DWORD * room)(), wintypes.DWORD()
        if not _kernel32().K32EnumProcesses(ids, ctypes.sizeof(ids), ctypes.byref(used)):
            return []
        if used.value < ctypes.sizeof(ids):
            return [pid for pid in ids[: used.value // ctypes.sizeof(wintypes.DWORD)] if pid]
        room *= 2


def _image_path(pid: int) -> str:
    handle = _kernel32().OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return ""
    try:
        text = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(len(text))
        done = _kernel32().QueryFullProcessImageNameW(handle, 0, text, ctypes.byref(size))
        return text.value if done else ""
    finally:
        _kernel32().CloseHandle(handle)


def _protected_image_path(pid: int, devices: Mapping[str, str]) -> str:
    """Windows refuses to open system processes for a normal user, but still tells their file
    name here, in the form \\Device\\HarddiskVolume3\\folder\\file.exe."""
    text = ctypes.create_unicode_buffer(32767)
    name = _UnicodeString(0, ctypes.sizeof(text) - 2, ctypes.addressof(text))
    query = _ProcessImage(pid, name)
    ask = ctypes.WinDLL("ntdll").NtQuerySystemInformation
    ask.argtypes = [ctypes.c_int, ctypes.c_void_p, wintypes.ULONG, ctypes.c_void_p]
    if ask(88, ctypes.byref(query), ctypes.sizeof(query), None) != 0:  # SystemProcessIdInformation
        return ""
    for device, drive in devices.items():
        if text.value.startswith(device + "\\"):
            return drive + text.value[len(device) :]
    return ""


def _devices() -> dict[str, str]:
    """Windows' internal device names and the drive letters they belong to."""
    devices = {}
    text = ctypes.create_unicode_buffer(1024)
    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        if _kernel32().QueryDosDeviceW(f"{letter}:", text, len(text)):
            devices[text.value] = f"{letter}:"
    return devices
