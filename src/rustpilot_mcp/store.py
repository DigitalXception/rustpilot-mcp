"""Current-user DPAPI storage and explicit Windows disclosure operations."""

import atexit
import base64
from contextlib import ExitStack, contextmanager, nullcontext
import ctypes as C
from ctypes import wintypes as W
from datetime import UTC, datetime
from functools import cache, wraps
import json
import math
import ntpath
import os
from pathlib import PureWindowsPath
import re
from secrets import token_bytes
import sys
import tempfile
import threading
import time
from typing import NamedTuple

from . import dispatch_audit


_MAX_SECRET = 65_536
_MAX_STORE = 16 * 1024 * 1024
_MAX_ENV = 1024 * 1024
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_VAR = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ENV_FILE = re.compile(r"\.env(?:\.[A-Za-z0-9_-]+)*", re.IGNORECASE | re.ASCII)
_ENV_LINE = re.compile(
    r"[ \t]*(?:export[ \t]+)?(?P<key>[A-Za-z_][A-Za-z0-9_]*)[ \t]*="
    r"[ \t]*+(?:'(?:[^'\\]|\\.)*'[ \t]*+|\"(?:[^\"\\]|\\.)*\"[ \t]*+|[^'\"#]*+)(?:#.*)?"
)
_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{6})?\+00:00")
_META = ("name", "service", "length", "created_at", "updated_at", "last4")
_LOCK = threading.RLock()  # All instances in the aggregator share one transaction lock.
_CLIPBOARD_LOCK = threading.RLock()
# Only one clipboard item can require cleanup. Guard its identity and timer together.
_PENDING_WRITE = None
_CLEANUP_TIMER = None
_CLEANUP_FAILED = False  # A tracked receipt exhausted cleanup attempts.
_UNVERIFIED_CLEAR = False  # Clearing was requested but could not be verified.
_CLEANUP_BACKOFF = (0, 0.025, 0.05, 0.1, 0.2, 0.4, 0.5, 0.5, 0.5, 0.5)
# An unknown secret can be a single character, so no nonempty failure marker is safe.
_REDACTION_FAILURE = ""
_CF_UNICODETEXT = 13
_RECEIPT_FORMAT = "RustpilotPrivateClipboardReceipt"
_INVALID_HANDLE = C.c_void_p(-1).value


class VaultError(Exception):
    """Never carry operating system diagnostics, labels, paths, or values."""


class _Failure(VaultError):
    pass


class ClipboardCleanupPending(VaultError):
    """Clipboard cleanup could not be verified."""


class EnvWriteRolledBack(VaultError):
    """The env export failed and the prior destination state was restored."""


class EnvRecoveryIncomplete(VaultError):
    """The env export failed and the prior destination state was not verified."""


class _ClipboardWrite(NamedTuple):
    sequence: int  # Zero until a private write's post-close sequence is known.
    format_id: int
    nonce: bytes
    owner: int | None = None


class _Message(C.Structure):
    _fields_ = [("hwnd", W.HWND), ("message", W.UINT), ("wparam", W.WPARAM),
                ("lparam", W.LPARAM), ("time", W.DWORD), ("point", W.POINT), ("private", W.DWORD)]


class _Blob(C.Structure):
    _fields_ = [("size", W.DWORD), ("data", C.c_void_p)]


class _FileInfo(C.Structure):
    _fields_ = [
        ("attributes", W.DWORD), ("created", W.FILETIME), ("accessed", W.FILETIME),
        ("written", W.FILETIME), ("volume", W.DWORD), ("size_high", W.DWORD),
        ("size_low", W.DWORD), ("links", W.DWORD), ("index_high", W.DWORD),
        ("index_low", W.DWORD),
    ]


class _KeyboardInput(C.Structure):
    _fields_ = [("vk", W.WORD), ("scan", W.WORD), ("flags", W.DWORD),
                ("time", W.DWORD), ("extra", C.c_size_t)]


class _MouseInput(C.Structure):
    _fields_ = [("dx", W.LONG), ("dy", W.LONG), ("data", W.DWORD), ("flags", W.DWORD),
                ("time", W.DWORD), ("extra", C.c_size_t)]


class _HardwareInput(C.Structure):
    _fields_ = [("message", W.DWORD), ("low", W.WORD), ("high", W.WORD)]


class _InputData(C.Union):
    _fields_ = [("keyboard", _KeyboardInput), ("mouse", _MouseInput), ("hardware", _HardwareInput)]


class _Input(C.Structure):
    _fields_ = [("kind", W.DWORD), ("data", _InputData)]


def _require(condition):
    if not condition:
        raise _Failure()


def _bind(lib, name, result, *args):
    fn = getattr(lib, name)
    fn.restype, fn.argtypes = result, args


@cache
def _crypto():
    _require(os.name == "nt")
    crypt = C.WinDLL("crypt32", use_last_error=True)
    kernel = C.WinDLL("kernel32", use_last_error=True)
    blob = C.POINTER(_Blob)
    _bind(crypt, "CryptProtectData", W.BOOL, blob, W.LPCWSTR, blob, W.LPVOID, W.LPVOID, W.DWORD, blob)
    _bind(crypt, "CryptUnprotectData", W.BOOL, blob, C.POINTER(W.LPWSTR), blob, W.LPVOID, W.LPVOID, W.DWORD, blob)
    _bind(kernel, "LocalFree", W.HLOCAL, W.HLOCAL)
    return crypt, kernel


def _wipe_buffer(buf):
    if buf:
        C.memset(C.addressof((C.c_ubyte * len(buf)).from_buffer(buf)), 0, len(buf))


def _dpapi(buf, *, protect):
    crypt, kernel = _crypto()
    _require(0 < len(buf) <= _MAX_STORE)
    storage = (C.c_ubyte * len(buf)).from_buffer(buf)
    source, out = _Blob(len(buf), C.addressof(storage)), _Blob()
    call = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    try:
        # CRYPTPROTECT_UI_FORBIDDEN; no CRYPTPROTECT_LOCAL_MACHINE flag.
        operation = "protect" if protect else "unprotect"
        with dispatch_audit.dispatch(dispatch_audit.Route.DPAPI, operation) as attempt:
            ok = call(C.byref(source), None, None, None, None, 1, C.byref(out))
            if attempt is not None:
                attempt.sent()
                attempt.ack(error=not ok)
        _require(ok)
        _require(out.data and 0 < out.size <= _MAX_STORE)
        result = bytearray(out.size)
        C.memmove((C.c_ubyte * out.size).from_buffer(result), out.data, out.size)
        return result
    finally:
        if out.data:
            try:
                C.memset(out.data, 0, out.size)
            finally:
                kernel.LocalFree(out.data)


def _encrypt(value):
    buf = bytearray(value, "utf-8")
    try:
        return base64.b64encode(_dpapi(buf, protect=True)).decode("ascii")
    finally:
        _wipe_buffer(buf)


def _decrypt(record):
    encrypted = bytearray(base64.b64decode(record["ciphertext"], validate=True))
    plain = _dpapi(encrypted, protect=False)
    try:
        value = plain.decode("utf-8")
        _require("\0" not in value and len(value) == record["length"] and _last4(value) == record["last4"])
        return value
    finally:
        _wipe_buffer(plain)


@cache
def _desktop():
    _require(os.name == "nt")
    user = C.WinDLL("user32", use_last_error=True)
    kernel = C.WinDLL("kernel32", use_last_error=True)
    _bind(user, "CreateWindowExW", W.HWND, W.DWORD, W.LPCWSTR, W.LPCWSTR, W.DWORD,
          C.c_int, C.c_int, C.c_int, C.c_int, W.HWND, W.HMENU, W.HINSTANCE, W.LPVOID)
    _bind(user, "DestroyWindow", W.BOOL, W.HWND)
    _bind(user, "IsWindow", W.BOOL, W.HWND)
    _bind(user, "GetMessageW", W.BOOL, C.POINTER(_Message), W.HWND, W.UINT, W.UINT)
    _bind(user, "DispatchMessageW", C.c_ssize_t, C.POINTER(_Message))
    _bind(user, "OpenClipboard", W.BOOL, W.HWND)
    _bind(user, "CloseClipboard", W.BOOL)
    _bind(user, "EmptyClipboard", W.BOOL)
    _bind(user, "GetClipboardOwner", W.HWND)
    _bind(user, "GetClipboardSequenceNumber", W.DWORD)
    _bind(user, "IsClipboardFormatAvailable", W.BOOL, W.UINT)
    _bind(user, "GetClipboardData", W.HANDLE, W.UINT)
    _bind(user, "SetClipboardData", W.HANDLE, W.UINT, W.HANDLE)
    _bind(user, "RegisterClipboardFormatW", W.UINT, W.LPCWSTR)
    _bind(user, "GetForegroundWindow", W.HWND)
    _bind(user, "SendInput", W.UINT, W.UINT, C.POINTER(_Input), C.c_int)
    _bind(kernel, "GlobalAlloc", W.HGLOBAL, W.UINT, C.c_size_t)
    _bind(kernel, "GlobalSize", C.c_size_t, W.HGLOBAL)
    _bind(kernel, "GlobalLock", W.LPVOID, W.HGLOBAL)
    _bind(kernel, "GlobalUnlock", W.BOOL, W.HGLOBAL)
    _bind(kernel, "GlobalFree", W.HGLOBAL, W.HGLOBAL)
    return user, kernel


@contextmanager
def _clipboard_owner(user):
    # EmptyClipboard needs a non-NULL owner before SetClipboardData.
    hwnd = user.CreateWindowExW(0, "STATIC", None, 0, 0, 0, 0, 0, None, None, None, None)
    _require(hwnd)
    try:
        yield hwnd
    finally:
        user.DestroyWindow(hwnd)


@cache
def _publisher_window():
    """One live, message-pumped owner until process exit, including during atexit."""
    user, _ = _desktop()
    ready = threading.Event()
    windows = []

    def run():
        try:
            with _clipboard_owner(user) as hwnd:
                windows.append(hwnd)
                ready.set()
                message = _Message()
                # In particular, allow a competing clipboard owner to send
                # WM_DESTROYCLIPBOARD without waiting on the aggregator thread.
                while user.GetMessageW(C.byref(message), None, 0, 0) > 0:
                    user.DispatchMessageW(C.byref(message))
        except Exception:
            pass  # Never emit a thread traceback or native diagnostics.
        finally:
            ready.set()

    threading.Thread(target=run, name="rustpilot-clipboard-owner", daemon=True).start()
    _require(ready.wait(3.0) and windows)
    return windows[0]


@contextmanager
def _clipboard(hwnd=None, *, timeout=1.0):
    user, kernel = _desktop()
    # Use a distinct HWND even for read/cleanup. A NULL opener is not a
    # reliable exclusivity boundary against another process using NULL.
    with (_clipboard_owner(user) if hwnd is None else nullcontext(hwnd)) as window:
        deadline = time.monotonic() + timeout
        while not user.OpenClipboard(window):
            _require(time.monotonic() < deadline)
            time.sleep(0.01)
        try:
            yield user, kernel
        finally:
            _require(user.CloseClipboard())


def _clipboard_text(user, kernel):
    handle = user.GetClipboardData(_CF_UNICODETEXT)
    _require(handle)
    size = kernel.GlobalSize(handle)
    _require(2 <= size <= 4 * _MAX_SECRET + 64)
    ptr = kernel.GlobalLock(handle)
    _require(ptr)
    try:
        units = (C.c_uint16 * (size // 2)).from_address(ptr)
        end = next((i for i, unit in enumerate(units) if unit == 0), None)
        _require(end is not None)
        return C.wstring_at(ptr, end)
    finally:
        kernel.GlobalUnlock(handle)


def _read_snapshot(*, wipe=False):
    acquired = False
    retry = None
    try:
        with _clipboard() as (user, kernel):
            acquired = True
            if not user.IsClipboardFormatAvailable(_CF_UNICODETEXT):
                return None
            try:
                return _clipboard_text(user, kernel)
            finally:
                if wipe:
                    # Keep acquisition, attempted decode and wipe in the same
                    # Win32 open interval (even if GetClipboardData fails).
                    if user.EmptyClipboard():
                        _forget_write(emptied=True)
                    else:
                        sequence = user.GetClipboardSequenceNumber()
                        if not sequence:
                            _note_unverified_clear()
                            raise ClipboardCleanupPending() from None
                        retry = _PENDING_WRITE
                        if retry is None or retry.sequence != sequence:
                            retry = _ClipboardWrite(sequence, 0, b"")
                            _remember_write(retry)
    except Exception:
        if wipe and not acquired:
            _note_unverified_clear()
            raise ClipboardCleanupPending() from None
        raise
    finally:
        if retry is not None:
            _cleanup_required(retry)


def _publish_format(user, kernel, fmt, buf):
    # GMEM_MOVEABLE | GMEM_ZEROINIT; transfer ownership only on success.
    handle = kernel.GlobalAlloc(0x0042, len(buf))
    _require(handle)
    try:
        ptr = kernel.GlobalLock(handle)
        _require(ptr)
        try:
            C.memmove(ptr, (C.c_ubyte * len(buf)).from_buffer(buf), len(buf))
        finally:
            kernel.GlobalUnlock(handle)
        _require(user.SetClipboardData(fmt, handle))
        handle = None
    finally:
        if handle:
            try:
                ptr = kernel.GlobalLock(handle)
                if ptr:
                    try:
                        C.memset(ptr, 0, len(buf))
                    finally:
                        kernel.GlobalUnlock(handle)
            finally:
                kernel.GlobalFree(handle)


def _has_nonce(user, kernel, format_id, nonce):
    if not user.IsClipboardFormatAvailable(format_id):
        return False
    handle = user.GetClipboardData(format_id)
    _require(handle and kernel.GlobalSize(handle) >= len(nonce))
    ptr = kernel.GlobalLock(handle)
    _require(ptr)
    try:
        return C.string_at(ptr, len(nonce)) == nonce
    finally:
        kernel.GlobalUnlock(handle)


def _publish(value):
    _require(isinstance(value, str) and len(value) <= _MAX_SECRET and "\0" not in value)
    buf = bytearray(value, "utf-16-le")
    try:
        buf.extend(b"\0\0")
        nonce = token_bytes(32)
        user, _ = _desktop()
        receipt_format = user.RegisterClipboardFormatW(_RECEIPT_FORMAT)
        formats = [user.RegisterClipboardFormatW(label) for label in (
            "ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory",
            "CanUploadToCloudClipboard",
        )]
        _require(receipt_format and all(formats))
        hwnd = _publisher_window()
        _require(user.IsWindow(hwnd))
        write = _ClipboardWrite(0, receipt_format, nonce, hwnd)
        try:
            with _clipboard(hwnd) as (user, kernel):
                _require(user.EmptyClipboard())
                _forget_write(emptied=True)
                try:
                    for fmt in formats:
                        _publish_format(user, kernel, fmt, bytearray(4))
                    _publish_format(user, kernel, receipt_format, bytearray(nonce))
                    # Record an owner-bound receipt before disclosing anything.
                    # Keep it if opening or sampling after CloseClipboard fails.
                    _remember_write(write)
                    _publish_format(user, kernel, _CF_UNICODETEXT, buf)
                except BaseException:
                    if user.EmptyClipboard():  # Still locked; no replacement can exist.
                        _forget_write(emptied=True)
                    raise
            # CloseClipboard may advance the sequence. Verify identity under a
            # fresh lock and only then upgrade the already tracked receipt.
            with _clipboard() as (user, kernel):
                _require(_matches_write(user, kernel, write))
                sequence = user.GetClipboardSequenceNumber()
                _require(sequence)
                write = write._replace(sequence=sequence)
                _remember_write(write)
            return write
        except BaseException:
            # Take the tracked receipt even if interrupted while upgrading it.
            pending = _PENDING_WRITE
            if pending is not None and pending.nonce == nonce:
                _cleanup_required(pending)
            raise
    finally:
        _wipe_buffer(buf)


def _matches_write(user, kernel, write):
    if write.sequence:
        sequence = user.GetClipboardSequenceNumber()
        _require(sequence)
        if sequence != write.sequence:
            return False
    else:
        _require(write.owner and write.format_id and write.nonce)
        if user.GetClipboardOwner() != write.owner:
            if user.IsWindow(write.owner):
                return False  # The original owner is alive, but the clipboard changed hands.
            # If that window unexpectedly died, losing its HWND does not prove
            # the data is gone. Do not clear or forget a still-present receipt.
            _require(not _has_nonce(user, kernel, write.format_id, write.nonce))
            return False
    return not write.format_id or _has_nonce(user, kernel, write.format_id, write.nonce)


def _cancel_cleanup_timer():
    global _CLEANUP_TIMER
    if _CLEANUP_TIMER is not None:
        _CLEANUP_TIMER.cancel()
        _CLEANUP_TIMER = None


def _remember_write(write):
    global _PENDING_WRITE
    _cancel_cleanup_timer()
    _PENDING_WRITE = write


def _forget_write(*, emptied):
    global _CLEANUP_FAILED, _UNVERIFIED_CLEAR
    _remember_write(None)
    _CLEANUP_FAILED = False
    if emptied:
        _UNVERIFIED_CLEAR = False


def _note_unverified_clear():
    global _UNVERIFIED_CLEAR
    _UNVERIFIED_CLEAR = True


def _finish_cleanup(write):
    """With the process lock held, retry or retain the pending identity."""
    global _CLEANUP_FAILED
    if _PENDING_WRITE != write:
        return True
    _cancel_cleanup_timer()
    for delay in _CLEANUP_BACKOFF:
        if delay:
            time.sleep(delay)
        try:
            with _clipboard(timeout=0) as (user, kernel):
                emptied = _matches_write(user, kernel, write)
                if emptied:
                    _require(user.EmptyClipboard())
        except Exception:
            continue
        # A replacement resolves this receipt, but does not verify a separate
        # explicit clear whose target could not be identified.
        _forget_write(emptied=emptied)
        return True
    _CLEANUP_FAILED = True
    return False


def _cleanup_required(write):
    global _CLEANUP_FAILED
    try:
        if _finish_cleanup(write):
            return
    except Exception:
        _CLEANUP_FAILED = True
    raise ClipboardCleanupPending() from None


def _report_cleanup_failure():
    # No tool data, OS diagnostics or traceback on stderr; never use MCP stdout.
    try:
        print("Rustpilot clipboard cleanup incomplete", file=sys.stderr, flush=True)
    except Exception:
        pass


def _expire(write):
    global _CLEANUP_FAILED
    with _CLIPBOARD_LOCK:
        try:
            if _finish_cleanup(write):
                return
        except Exception:
            if _PENDING_WRITE != write:
                return
            _CLEANUP_FAILED = True
    _report_cleanup_failure()


def clipboard_cleanup_pending() -> bool:
    """True after unresolved cleanup failure, not during a normal copy timer."""
    with _CLIPBOARD_LOCK:
        return _CLEANUP_FAILED or _UNVERIFIED_CLEAR


def cleanup_clipboard_on_shutdown() -> bool:
    """Cancel the timer and resolve owned writes; False if cleanup remains unverified."""
    global _CLEANUP_FAILED
    with _CLIPBOARD_LOCK:
        try:
            write = _PENDING_WRITE
            if write is not None:
                _finish_cleanup(write)
        except Exception:
            _CLEANUP_FAILED = True
        return not (_CLEANUP_FAILED or _UNVERIFIED_CLEAR)


@atexit.register
def _cleanup_at_exit():
    if not cleanup_clipboard_on_shutdown():
        _report_cleanup_failure()


def read_clipboard():
    """Read CF_UNICODETEXT locally; never publish this helper as a tool."""
    try:
        with _CLIPBOARD_LOCK:
            snapshot = _read_snapshot()
            return snapshot if snapshot is not None else ""
    except Exception:
        pass
    raise _Failure("Clipboard read failed")


def write_clipboard(text):
    """Publish private CF_UNICODETEXT and return its post-close sequence number."""
    pending = False
    try:
        with _CLIPBOARD_LOCK:
            return _publish(text).sequence
    except ClipboardCleanupPending:
        pending = True
    except Exception:
        pass
    del text
    if pending:
        raise ClipboardCleanupPending() from None
    raise _Failure("Clipboard write failed") from None


def clear_clipboard() -> None:
    """Explicitly empty the clipboard or raise ClipboardCleanupPending."""
    with _CLIPBOARD_LOCK:
        try:
            with _clipboard() as (user, _):
                _require(user.EmptyClipboard())
            _forget_write(emptied=True)
        except Exception:
            _note_unverified_clear()
            raise ClipboardCleanupPending() from None


def _send_keys(user, *events):
    def send(items):
        array = (_Input * len(items))(*(
            _Input(1, _InputData(keyboard=_KeyboardInput(vk, 0, 0 if down else 2, 0, 0)))
            for vk, down in items
        ))
        with dispatch_audit.dispatch(dispatch_audit.Route.INPUT, "send_input") as attempt:
            accepted = user.SendInput(len(array), array, C.sizeof(_Input))
            if attempt is not None:
                attempt.sent()
                attempt.ack(error=accepted != len(array))
            return accepted

    sent = send(events)
    if sent != len(events):
        pressed = []
        for key, down in events[:sent]:
            if down:
                pressed.append(key)
            elif key in pressed:
                pressed.remove(key)
        if pressed:
            send([(key, False) for key in reversed(pressed)])
        raise _Failure()


# Filesystem writes never follow reparse points. Pin each verified ancestor with
# a no-delete handle so checked paths cannot be renamed during an operation.
@cache
def _files():
    _require(os.name == "nt")
    kernel = C.WinDLL("kernel32", use_last_error=True)
    _bind(kernel, "GetDriveTypeW", W.UINT, W.LPCWSTR)
    _bind(kernel, "QueryDosDeviceW", W.DWORD, W.LPCWSTR, W.LPWSTR, W.DWORD)
    _bind(kernel, "CreateFileW", W.HANDLE, W.LPCWSTR, W.DWORD, W.DWORD, W.LPVOID, W.DWORD, W.DWORD, W.HANDLE)
    _bind(kernel, "CloseHandle", W.BOOL, W.HANDLE)
    _bind(kernel, "GetFileType", W.DWORD, W.HANDLE)
    _bind(kernel, "GetFileInformationByHandle", W.BOOL, W.HANDLE, C.POINTER(_FileInfo))
    _bind(kernel, "SetFileInformationByHandle", W.BOOL, W.HANDLE, C.c_int, W.LPVOID, W.DWORD)
    _bind(kernel, "GetFinalPathNameByHandleW", W.DWORD, W.HANDLE, W.LPWSTR, W.DWORD, W.DWORD)
    return kernel


_PROTECTED = {".git", ".ssh", ".gnupg", "tunnel-client", "skydive-sdk", "windows",
              "program files", "program files (x86)", "programdata", "system volume information"}
_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|conin\$|conout\$)", re.IGNORECASE)
_EXTENDED = "\\\\?\\"


def _component(part):
    folded = part.casefold()
    _require(part and part[-1] not in " ." and not any(ord(x) < 32 or x in '<>:"|?*' for x in part)
             and folded not in _PROTECTED and not folded.startswith("key" ".enc")
             and not _DEVICE.fullmatch(part.split(".", 1)[0].rstrip(" ")))


def _local_path(path, *, env=False):
    raw = os.fspath(path)
    _require(isinstance(raw, str) and raw)
    raw = raw.replace("/", "\\")
    drive, rest = ntpath.splitdrive(raw)
    _require(not raw.startswith("\\") and (not drive or (re.fullmatch(r"[A-Za-z]:", drive) and rest.startswith("\\"))))
    for part in rest.split("\\"):
        if part and part != ".":
            _component(part)  # Refuse traversal before any normalization.
    _require(rest and not rest.endswith("\\") and rest.rsplit("\\", 1)[-1] != ".")
    absolute = PureWindowsPath(os.path.abspath(raw))
    _require(re.fullmatch(r"[A-Za-z]:", absolute.drive) and absolute.root and len(absolute.parts) > 1)
    for part in absolute.parts[1:]:
        _component(part)
        if env:
            _require(part.casefold() != "rustpilot-vault")
    _require(bool(_ENV_FILE.fullmatch(absolute.name)) == env)
    if not env:
        _require(not absolute.name.casefold().endswith(".key"))
    return absolute


def _delete_new_file(kernel, handle):
    # FileDispositionInfo: delete this new regular file on handle close, not
    # whichever item might later exist at the same pathname.
    delete = C.c_ubyte(1)  # FILE_DISPOSITION_INFO.DeleteFile is BOOLEAN.
    if not kernel.SetFileInformationByHandle(handle, 4, C.byref(delete), C.sizeof(delete)):
        raise EnvRecoveryIncomplete() from None


def _checked_handle(kernel, path, *, directory=False, write=False, create=False):
    target = _EXTENDED + str(path)
    # FILE_READ_ATTRIBUTES for pinned directories. OPEN_REPARSE_POINT avoids
    # following the path's final component, and FILE_SHARE_DELETE is omitted.
    access = 0x80 if directory else (0xC0000000 if write else 0x80000000)
    if create:
        access |= 0x10000  # DELETE: a newly created .env can be removed on failure.
    share = 1 if write else 3  # Exclude other writers to an open .env target.
    flags = 0x00200000 | (0x02000000 if directory else 0x80)
    handle = kernel.CreateFileW(target, access, share, None, 1 if create else 3, flags, None)
    if handle == _INVALID_HANDLE:
        if C.get_last_error() in {2, 3}:
            raise FileNotFoundError()
        raise _Failure()
    _require(handle)
    try:
        info = _FileInfo()
        _require(kernel.GetFileType(handle) == 1 and kernel.GetFileInformationByHandle(handle, C.byref(info)))
        _require(not info.attributes & 0x400 and bool(info.attributes & 0x10) == directory)
        _require(directory or info.links == 1)  # No writes or reads via a hardlink alias.
        actual = C.create_unicode_buffer(32_768)
        length = kernel.GetFinalPathNameByHandleW(handle, actual, len(actual), 0)
        # A different normalized path also rejects 8.3 aliases of protected names.
        _require(0 < length < len(actual) and actual.value.lower() == target.lower())
        return handle
    except BaseException:
        try:
            if create:
                _delete_new_file(kernel, handle)
        finally:
            kernel.CloseHandle(handle)
        raise


@contextmanager
def _pinned_parent(path, *, create=False):
    kernel = _files()
    current = PureWindowsPath(path.anchor)
    mapping = C.create_unicode_buffer(32_768)
    _require(kernel.GetDriveTypeW(str(current)) == 3
             and kernel.QueryDosDeviceW(path.drive, mapping, len(mapping))
             and re.fullmatch(r"\\Device\\HarddiskVolume[0-9]+", mapping.value, re.IGNORECASE))
    with ExitStack() as pins:
        for part in (None, *path.parts[1:-1]):
            if part is not None:
                current /= part
            try:
                handle = _checked_handle(kernel, current, directory=True)
            except FileNotFoundError:
                if not create or part is None:
                    raise
                try:
                    os.mkdir(_EXTENDED + str(current))
                except FileExistsError:
                    pass
                handle = _checked_handle(kernel, current, directory=True)
            pins.callback(kernel.CloseHandle, handle)
        yield kernel


@contextmanager
def _file(kernel, path, *, write=False):
    import msvcrt

    fresh = False
    try:
        handle = _checked_handle(kernel, path, write=write)
    except FileNotFoundError:
        if not write:
            raise
        # CREATE_NEW refuses a file introduced after OPEN_EXISTING failed.
        handle = _checked_handle(kernel, path, write=True, create=True)
        fresh = True
    fd = stream = None
    try:
        fd = msvcrt.open_osfhandle(handle, (os.O_RDWR if write else os.O_RDONLY) | os.O_BINARY | os.O_NOINHERIT)
        stream = os.fdopen(fd, "r+b" if write else "rb", buffering=0 if write else -1)
        yield stream, fresh
    except BaseException:
        if fresh:
            _delete_new_file(kernel, handle)
        raise
    finally:
        # Unbuffered .env I/O: closing cannot flush any stale unwritten payload.
        if stream is not None:
            stream.close()
        elif fd is not None:
            os.close(fd)
        else:
            kernel.CloseHandle(handle)


def _store_path(override):
    if override is None:
        appdata = os.environ.get("APPDATA")
        _require(appdata and ntpath.isabs(appdata))
        override = ntpath.join(appdata, "rustpilot-vault", ".".join(("vault", "enc", "json")))
    return _local_path(override)


def _valid_label(name, service=""):
    return (isinstance(name, str) and bool(_NAME.fullmatch(name)) and isinstance(service, str)
            and len(service) <= 128 and (not service or service.isprintable()))


def _labels_safe(value, *labels):
    return all(value != label and (len(value) < 8 or value not in label) for label in labels)


def _last4(value):
    return value[-4:] if len(value) >= 12 else "****"


def _metadata(record):
    return {key: record[key] for key in _META}


def _validate(records):
    _require(type(records) is dict)
    for name, record in records.items():
        _require(type(record) is dict and set(record) == {*_META, "ciphertext"})
        _require(name == record["name"] and _valid_label(name, record["service"]))
        length, suffix = record["length"], record["last4"]
        _require(type(length) is int and 0 < length <= _MAX_SECRET)
        _require(type(suffix) is str and len(suffix) == 4 and "\0" not in suffix and (length >= 12 or suffix == "****"))
        for key in ("created_at", "updated_at"):
            _require(type(record[key]) is str and _STAMP.fullmatch(record[key]))
        ciphertext = record["ciphertext"]
        _require(type(ciphertext) is str and bool(base64.b64decode(ciphertext, validate=True)))
    return records


def _unique_pairs(pairs):
    obj = {}
    for key, value in pairs:
        _require(key not in obj)
        obj[key] = value
    return obj


def _load(path):
    try:
        with _pinned_parent(path) as kernel, _file(kernel, path) as (stream, _):
            payload = stream.read(_MAX_STORE + 1)
    except FileNotFoundError:
        return {}
    _require(len(payload) <= _MAX_STORE)
    data = json.loads(payload, object_pairs_hook=_unique_pairs)
    _require(type(data) is dict and set(data) == {"version", "entries"}
             and type(data["version"]) is int and data["version"] == 1)
    return _validate(data["entries"])


def _save(path, entries):
    payload = json.dumps({"version": 1, "entries": entries}, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    _require(len(payload) <= _MAX_STORE)
    with _pinned_parent(path, create=True):
        tmp = None
        try:
            with tempfile.NamedTemporaryFile(mode="wb", prefix=".dpapi-", dir=_EXTENDED + str(path.parent), delete=False) as stream:
                tmp = stream.name
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, _EXTENDED + str(path))
            tmp = None
        finally:
            if tmp is not None:
                os.unlink(tmp)


def _env_value(value):
    # No new records, shell expansions, or parser-dependent multiline escapes.
    _require(not any(ord(ch) < 32 or 127 <= ord(ch) <= 159 or ch in "$`\u2028\u2029" for ch in value))
    if re.fullmatch(r"[A-Za-z0-9_./@%+=:,-]+", value):
        return value
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _env_payload(raw, variable, assignment):
    # Only conventional single-line dotenv assignments; don't rewrite an
    # unfamiliar format or put the plaintext inside a preceding value.
    had_bom = raw.startswith(b"\xef\xbb\xbf")
    text = raw.decode("utf-8-sig")
    newline = "\r\n" if "\r\n" in text else "\n"
    text = text.replace("\r\n", "\n")
    _require(not any(ord(ch) < 32 and ch not in "\n\t" or ch in "\u0085\u2028\u2029" for ch in text))
    lines = []
    inserted = False
    for line in text.removesuffix("\n").split("\n") if text else ():
        _require(not line.endswith("\\"))  # No line continuations.
        if not line.strip() or line.lstrip(" \t").startswith("#"):
            lines.append(line)
            continue
        match = _ENV_LINE.fullmatch(line)
        _require(match)
        if match["key"].upper() != variable.upper():
            lines.append(line)
        elif not inserted:
            lines.append(assignment)
            inserted = True
    if not inserted:
        lines.append(assignment)
    return bytearray(newline.join((*lines, "")), "utf-8-sig" if had_bom else "utf-8")


def _read_env_bytes(stream, buf):
    with memoryview(buf) as view:
        offset = 0
        while offset < len(view):
            count = stream.readinto(view[offset:])
            _require(count is not None and count > 0)
            offset += count


def _commit_env_bytes(stream, buf):
    stream.seek(0)
    with memoryview(buf) as view:
        offset = 0
        while offset < len(view):
            count = stream.write(view[offset:])
            _require(count is not None and count > 0)
            offset += count
    stream.truncate(len(buf))
    os.fsync(stream.fileno())


def _write_env(path, variable, value):
    assignment = f"{variable}={_env_value(value)}"
    with _pinned_parent(path) as kernel, _file(kernel, path, write=True) as (stream, fresh):
        length = os.fstat(stream.fileno()).st_size
        _require(0 <= length <= _MAX_ENV)
        raw = bytearray(length)
        payload = None
        try:
            _read_env_bytes(stream, raw)
            payload = _env_payload(raw, variable, assignment)
            _require(len(payload) <= _MAX_ENV)
            # Only the pinned target is written, never a plaintext staging file.
            # This is rollback, not a crash-atomic transaction: a reader may
            # observe an in-flight write, and hard termination skips recovery.
            try:
                _commit_env_bytes(stream, payload)
            except BaseException as exc:
                if not fresh:
                    try:
                        _commit_env_bytes(stream, raw)
                    except BaseException:
                        raise EnvRecoveryIncomplete() from None
                # A new file is deleted by handle on failure, in _file().
                if isinstance(exc, Exception):
                    raise EnvWriteRolledBack() from None
                raise
        finally:
            if payload is not None:
                _wipe_buffer(payload)
            _wipe_buffer(raw)


def _operation(method):
    @wraps(method)
    def wrapped(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except (ClipboardCleanupPending, EnvRecoveryIncomplete, EnvWriteRolledBack):
            raise  # The wire caller maps only these types to fixed error codes.
        except Exception:
            return {"ok": False, "error": "Vault operation failed"}
    return wrapped


def _clipboard_operation(method):
    @wraps(method)
    def wrapped(*args, **kwargs):
        with _CLIPBOARD_LOCK:
            return method(*args, **kwargs)
    return wrapped


class Vault:
    """Synchronous local API, returning status and approved metadata only."""

    def __init__(self):
        self._override = os.environ.get("RUSTPILOT_VAULT_PATH")

    def _path(self):
        return _store_path(self._override)

    def _value(self, name):
        _require(_valid_label(name))
        with _LOCK:
            return _decrypt(_load(self._path())[name])

    @_operation
    @_clipboard_operation
    def vault_capture_from_clipboard(self, name, service="", clear_clipboard=True):
        _require(_valid_label(name, service) and type(clear_clipboard) is bool)
        path = self._path()
        value = _read_snapshot(wipe=clear_clipboard)
        _require(value is not None and 0 < len(value) <= _MAX_SECRET and "\0" not in value)
        _require(_labels_safe(value, name, service))
        with _LOCK:
            entries = _load(path)
            for label, record in entries.items():
                _require(_labels_safe(value, label, record["service"]))
                if label != name:
                    _require(_labels_safe(_decrypt(record), name, service))
            now = datetime.now(UTC).isoformat()
            record = dict(name=name, service=service, length=len(value), last4=_last4(value),
                          created_at=entries.get(name, {}).get("created_at", now), updated_at=now,
                          ciphertext=_encrypt(value))
            entries[name] = record
            _save(path, entries)
            return {"ok": True, **_metadata(record)}

    @_operation
    def vault_list(self):
        with _LOCK:
            entries = _load(self._path())
            return {"ok": True, "entries": [_metadata(entries[name]) for name in sorted(entries)]}

    @_operation
    @_clipboard_operation
    def vault_copy_to_clipboard(self, name, auto_clear_seconds=30):
        delay = 0.0
        if auto_clear_seconds is not None:
            _require(type(auto_clear_seconds) in (int, float))
            delay = float(auto_clear_seconds)
            _require(math.isfinite(delay) and 0 <= delay <= threading.TIMEOUT_MAX)
        write = _publish(self._value(name))
        if delay:
            global _CLEANUP_TIMER
            try:
                timer = threading.Timer(delay, _expire, args=(write,))
                timer.daemon = True
                _CLEANUP_TIMER = timer
                timer.start()
            except BaseException:
                _cleanup_required(write)
                raise
        return {"ok": True}

    @_operation
    @_clipboard_operation
    def vault_paste_into_focused(self, name, press_enter=False):
        _require(type(press_enter) is bool)
        user, _ = _desktop()
        foreground = user.GetForegroundWindow()
        _require(foreground)
        write = _publish(self._value(name))
        try:
            with _clipboard() as (user, kernel):
                _require(_matches_write(user, kernel, write))
            _require(user.GetForegroundWindow() == foreground and user.GetClipboardSequenceNumber() == write.sequence)
            _send_keys(user, (0x11, True), (0x56, True), (0x56, False), (0x11, False))
            time.sleep(0.2)
            if press_enter:
                _require(user.GetForegroundWindow() == foreground)
                _send_keys(user, (0x0D, True), (0x0D, False))
            return {"ok": True}
        finally:
            _cleanup_required(write)

    @_operation
    def vault_write_env(self, name, env_path, var_name):
        _require(isinstance(var_name, str) and len(var_name) <= 256 and _VAR.fullmatch(var_name))
        path = _local_path(env_path, env=True)
        with _LOCK:
            _write_env(path, var_name, self._value(name))
        return {"ok": True}

    @_operation
    def vault_delete(self, name):
        _require(_valid_label(name))
        path = self._path()
        with _LOCK:
            entries = _load(path)
            del entries[name]
            _save(path, entries)
        return {"ok": True}

    def redact_text(self, text):
        """Redact all nonempty stored values, suppressing unsafe output entirely."""
        try:
            _require(type(text) is str)
            with _LOCK:
                records = _load(self._path())
                secrets = [(_decrypt(record), name) for name, record in sorted(records.items())]
            if not secrets:
                return text
            values = {value for value, _ in secrets}
            # Store the furthest match at each index, including overlapping
            # occurrences of the same value. Strings that only touch stay separate.
            spans = {}
            for value, name in secrets:
                start = text.find(value)
                while start >= 0:
                    end = start + len(value)
                    if start not in spans or spans[start][0] < end:
                        spans[start] = (end, name)
                    start = text.find(value, start + 1)
            if not spans:
                return text
            # Never run matching on inserted markers. Use a nameless marker if
            # a name is unsafe, or omit the span if neither marker is safe.
            anonymous = "[REDACTED]"
            if any(value in anonymous for value in values):
                anonymous = ""
            markers = {}
            output = []
            end = 0
            marker = ""
            for start, (stop, name) in sorted(spans.items()):
                if start >= end:
                    output.extend((marker, text[end:start]))
                    if name not in markers:
                        named = f"[REDACTED:{name}]"
                        markers[name] = anonymous if any(value in named for value in values) else named
                    marker = markers[name]
                end = max(end, stop)
            output.extend((marker, text[end:]))
            redacted = "".join(output)
            # Joining fragments or adjacent markers can create a new match.
            return _REDACTION_FAILURE if any(value in redacted for value in values) else redacted
        except Exception:
            return _REDACTION_FAILURE


def redact_text(text):
    """Use the configured vault to redact a string without propagating errors."""
    try:
        return Vault().redact_text(text)
    except Exception:
        return _REDACTION_FAILURE
