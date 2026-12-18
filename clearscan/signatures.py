"""Asks Windows whether a file carries a digital signature that it trusts (Authenticode).

Most Windows programs are not signed in the file itself: their hash is listed in a signed catalog
under System32\\CatRoot. Both kinds are checked.

Nothing is downloaded. A certificate that was withdrawn is therefore noticed only if Windows
already lists it as untrusted, and a genuine signature can come out as "invalid" on a computer
that has never met its root certificate.

"valid" says who published a file, not that it is harmless: certificates get stolen. Only treat it
as a reason to doubt a rule, never as a reason to ignore the list of known malware.
"""

from __future__ import annotations

import ctypes
import struct
from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import POINTER, byref, c_void_p, c_wchar_p, sizeof
from dataclasses import dataclass

from . import paths


@dataclass(frozen=True)
class Signature:
    status: str  # "valid", "invalid" (broken, altered, untrusted, expired), "unsigned", "unknown"
    signer: str  # name on the certificate, also when invalid (then it proves nothing); may be ""


UNSIGNED = Signature("unsigned", "")
UNKNOWN = Signature("unknown", "")


def check(path: str) -> Signature:
    """Never raises, shows no window and uses no network. Safe to call from several threads."""
    if not paths.IS_WINDOWS:
        return UNKNOWN
    try:
        path = paths.io_path(path)
        with open(path, "rb") as file:
            handle = msvcrt.get_osfhandle(file.fileno())
            result = _check_embedded(path, handle)
            if result.status == "valid" and _has_hidden_data(file):
                return Signature("invalid", result.signer)
            if result.status == "unsigned":
                result = _check_catalogs(path, handle)
            return result
    except Exception:  # noqa: BLE001 - a file that cannot be checked is "unknown", never a crash
        return UNKNOWN


def _has_hidden_data(file) -> bool:
    """True if something was added behind the signature inside a Windows program.

    The hash cannot cover the place where the signature itself is stored, so Windows accepts
    extra bytes there unless an administrator turned on EnableCertPaddingCheck. Malware uses this
    to carry code in a file that still looks genuine.
    """
    file.seek(0)
    head = file.read(4096)
    if head[:2] != b"MZ":
        return False
    start = struct.unpack_from("<I", head, 0x3C)[0]
    file.seek(start)
    head = file.read(0x108)
    if head[:4] != b"PE\0\0":
        return False
    directories = {0x10B: 120, 0x20B: 136}[struct.unpack_from("<H", head, 24)[0]]
    position, size = struct.unpack_from("<II", head, directories + 4 * 8)
    file.seek(position)
    table = file.read(size)
    signature = 8 + _der_length(table[8:24])  # after a header of 8 bytes
    return bool(table[signature:].strip(b"\0"))


def _der_length(data: bytes) -> int:
    """Size of the ASN.1 value (here: the signature) that data starts with."""
    if len(data) < 2 or data[1] < 0x80:
        return 2 + data[1] if len(data) >= 2 else 0
    count = data[1] & 0x7F
    return 2 + count + int.from_bytes(data[2 : 2 + count], "big")


# ------------------------------------------------------------------ Windows calls

if paths.IS_WINDOWS:
    import msvcrt
    from ctypes.wintypes import BOOL, BYTE, DWORD, HANDLE, HWND, LONG, LPCWSTR, LPWSTR, WCHAR

    class _Guid(ctypes.Structure):
        _fields_ = [("bytes", BYTE * 16)]

    class _FileInfo(ctypes.Structure):  # WINTRUST_FILE_INFO
        _fields_ = [
            ("cbStruct", DWORD),
            ("pcwszFilePath", LPCWSTR),
            ("hFile", HANDLE),
            ("pgKnownSubject", c_void_p),
        ]

    class _CatalogInfo(ctypes.Structure):  # WINTRUST_CATALOG_INFO
        _fields_ = [
            ("cbStruct", DWORD),
            ("dwCatalogVersion", DWORD),
            ("pcwszCatalogFilePath", LPCWSTR),
            ("pcwszMemberTag", LPCWSTR),
            ("pcwszMemberFilePath", LPCWSTR),
            ("hMemberFile", HANDLE),
            ("pbCalculatedFileHash", c_void_p),
            ("cbCalculatedFileHash", DWORD),
            ("pcCatalogContext", c_void_p),
            ("hCatAdmin", HANDLE),
        ]

    class _TrustData(ctypes.Structure):  # WINTRUST_DATA
        _fields_ = [
            ("cbStruct", DWORD),
            ("pPolicyCallbackData", c_void_p),
            ("pSIPClientData", c_void_p),
            ("dwUIChoice", DWORD),
            ("fdwRevocationChecks", DWORD),
            ("dwUnionChoice", DWORD),
            ("pInfo", c_void_p),
            ("dwStateAction", DWORD),
            ("hWVTStateData", HANDLE),
            ("pwszURLReference", LPWSTR),
            ("dwProvFlags", DWORD),
            ("dwUIContext", DWORD),
            ("pSignatureSettings", c_void_p),
        ]

    class _CatalogName(ctypes.Structure):  # CATALOG_INFO
        _fields_ = [("cbStruct", DWORD), ("wszCatalogFile", WCHAR * 260)]

    class _ProviderCert(ctypes.Structure):  # start of CRYPT_PROVIDER_CERT
        _fields_ = [("cbStruct", DWORD), ("pCert", c_void_p)]

    def _function(library, name, restype, *argtypes):
        function = getattr(library, name)
        function.restype = restype
        function.argtypes = argtypes
        return function

    # 0x800: load from System32 only, never from the folder ClearScan.exe happens to be in.
    _wintrust = ctypes.WinDLL("wintrust.dll", use_last_error=True, winmode=0x800)
    _crypt32 = ctypes.WinDLL("crypt32.dll", use_last_error=True, winmode=0x800)

    _verify_trust = _function(
        _wintrust, "WinVerifyTrust", LONG, HWND, POINTER(_Guid), POINTER(_TrustData)
    )
    _provider_data = _function(_wintrust, "WTHelperProvDataFromStateData", c_void_p, HANDLE)
    _provider_signer = _function(
        _wintrust, "WTHelperGetProvSignerFromChain", c_void_p, c_void_p, DWORD, BOOL, DWORD
    )
    _provider_cert = _function(
        _wintrust, "WTHelperGetProvCertFromChain", POINTER(_ProviderCert), c_void_p, DWORD
    )
    _cert_name = _function(
        _crypt32, "CertGetNameStringW", DWORD,
        c_void_p, DWORD, DWORD, c_void_p, LPWSTR, DWORD,
    )  # fmt: skip
    _open_catalogs = _function(
        _wintrust, "CryptCATAdminAcquireContext2", BOOL,
        POINTER(HANDLE), POINTER(_Guid), c_wchar_p, c_void_p, DWORD,
    )  # fmt: skip
    _close_catalogs = _function(_wintrust, "CryptCATAdminReleaseContext", BOOL, HANDLE, DWORD)
    _hash_file = _function(
        _wintrust, "CryptCATAdminCalcHashFromFileHandle2", BOOL,
        HANDLE, HANDLE, POINTER(DWORD), c_void_p, DWORD,
    )  # fmt: skip
    _next_catalog = _function(
        _wintrust, "CryptCATAdminEnumCatalogFromHash", HANDLE,
        HANDLE, c_void_p, DWORD, DWORD, POINTER(HANDLE),
    )  # fmt: skip
    _release_catalog = _function(
        _wintrust, "CryptCATAdminReleaseCatalogContext", BOOL, HANDLE, HANDLE, DWORD
    )
    _catalog_name = _function(
        _wintrust, "CryptCATCatalogInfoFromContext", BOOL, HANDLE, POINTER(_CatalogName), DWORD
    )

    # WINTRUST_ACTION_GENERIC_VERIFY_V2, {00AAC56B-CD44-11D0-8CC2-00C04FC295EE}
    _VERIFY_V2 = _Guid.from_buffer_copy(bytes.fromhex("6bc5aa0044cdd0118cc200c04fc295ee"))
    _NO_WINDOW = HWND(-1)
    _UI_NONE = 2
    _REVOKE_NONE = 0
    _CHOICE_FILE, _CHOICE_CATALOG = 1, 2
    _STATE_VERIFY, _STATE_CLOSE = 1, 2
    _FLAGS = 0x10 | 0x1000  # no revocation check, use only what is already on this computer
    _SIMPLE_DISPLAY_NAME = 4
    _ERROR_NOT_FOUND = 1168
    _CANNOT_HASH = {193, 1006}  # damaged program header, empty file

    # No signature, or a kind of file that cannot have one
    _NOT_SIGNED = {0x800B0100, 0x800B0001, 0x800B0003}
    # TRUST_E_SYSTEM_ERROR and CRYPT_E_FILE_ERROR say nothing about the signature
    _NOT_CHECKED = {0x80096001, 0x80092003}

    def _status(code: int) -> str:
        code &= 0xFFFFFFFF
        if code == 0:
            return "valid"
        if code in _NOT_SIGNED:
            return "unsigned"
        # The two groups of Windows errors about certificates and signatures
        if code >> 16 in (0x800B, 0x8009) and code not in _NOT_CHECKED:
            return "invalid"
        return "unknown"

    def _verify(choice: int, info: ctypes.Structure) -> Signature:
        data = _TrustData(
            cbStruct=sizeof(_TrustData),
            dwUIChoice=_UI_NONE,
            fdwRevocationChecks=_REVOKE_NONE,
            dwUnionChoice=choice,
            pInfo=ctypes.addressof(info),
            dwStateAction=_STATE_VERIFY,
            dwProvFlags=_FLAGS,
        )
        try:
            status = _status(_verify_trust(_NO_WINDOW, byref(_VERIFY_V2), byref(data)))
            signer = _signer(data.hWVTStateData) if status in ("valid", "invalid") else ""
            return Signature(status, signer)
        finally:
            data.dwStateAction = _STATE_CLOSE
            _verify_trust(_NO_WINDOW, byref(_VERIFY_V2), byref(data))

    def _signer(state: int | None) -> str:
        provider = _provider_data(state) if state else None
        signer = _provider_signer(provider, 0, False, 0) if provider else None
        cert = _provider_cert(signer, 0) if signer else None
        if not cert or not cert.contents.pCert:
            return ""
        name = ctypes.create_unicode_buffer(256)
        _cert_name(cert.contents.pCert, _SIMPLE_DISPLAY_NAME, 0, None, name, len(name))
        return name.value

    def _check_embedded(path: str, handle: int) -> Signature:
        info = _FileInfo(cbStruct=sizeof(_FileInfo), pcwszFilePath=path, hFile=handle)
        return _verify(_CHOICE_FILE, info)

    def _check_catalogs(path: str, handle: int) -> Signature:
        result = UNSIGNED
        for algorithm in ("SHA256", "SHA1"):
            with _catalogs(algorithm) as admin:
                digest = _catalog_hash(admin, handle)
                if digest is None:
                    return UNSIGNED
                for catalog in _find_catalogs(admin, digest):
                    info = _CatalogInfo(
                        cbStruct=sizeof(_CatalogInfo),
                        pcwszCatalogFilePath=catalog,
                        pcwszMemberTag=digest.raw.hex().upper(),
                        pcwszMemberFilePath=path,
                        hMemberFile=handle,
                        pbCalculatedFileHash=ctypes.addressof(digest),
                        cbCalculatedFileHash=len(digest),
                        hCatAdmin=admin,
                    )
                    found = _verify(_CHOICE_CATALOG, info)
                    if found.status == "valid":
                        return found
                    result = found  # listed, but this catalog is not trusted; try the next
        return result

    @contextmanager
    def _catalogs(algorithm: str) -> Iterator[HANDLE]:
        admin = HANDLE()
        if not _open_catalogs(byref(admin), None, algorithm, None, 0):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            yield admin
        finally:
            _close_catalogs(admin, 0)

    def _catalog_hash(admin: HANDLE, handle: int) -> ctypes.Array | None:
        """None for files Windows cannot hash, which therefore cannot be in a catalog."""
        size = DWORD(64)
        digest = ctypes.create_string_buffer(size.value)
        if not _hash_file(admin, handle, byref(size), digest, 0):
            error = ctypes.get_last_error()
            if error & 0xFFFF in _CANNOT_HASH:
                return None
            raise ctypes.WinError(error)
        return ctypes.create_string_buffer(digest.raw[: size.value], size.value)

    def _find_catalogs(admin: HANDLE, digest: ctypes.Array) -> Iterator[str]:
        current = HANDLE()
        names = []
        while True:
            # Each call releases the catalog passed to it, so none are left open at the end.
            found = _next_catalog(admin, digest, len(digest), 0, byref(current))
            if not found:
                if not names and ctypes.get_last_error() != _ERROR_NOT_FOUND:
                    raise ctypes.WinError(ctypes.get_last_error())
                return iter(names)
            current = HANDLE(found)
            name = _CatalogName(cbStruct=sizeof(_CatalogName))
            if _catalog_name(current, byref(name), 0):
                names.append(name.wszCatalogFile)
