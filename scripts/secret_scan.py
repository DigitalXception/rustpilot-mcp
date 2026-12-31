#!/usr/bin/env python3
"""Scan Git index blobs and tracked working copies without echoing matches."""

import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys

# Split detector literals so this file does not trigger its own rules.
MARKERS = re.compile(
    rb"(?<![A-Za-z0-9_])(?:" rb"sk" rb"-|tunnel" rb"_)"
    rb"|(?i:BEGIN (?:[A-Z0-9]+ ){0,4}PRIVATE " rb"KEY|vault[.]enc|key[.]enc)"
    rb"|CONTROL_PLANE_" rb"API_KEY"
    # Windows (including escaped separators), macOS, Linux and mounted drives.
    # Match just the start of a literal login, not <user>, %USERNAME%, $USER,
    # etc. Keep matches bounded by OVERLAP even for long profile names.
    rb"|(?:"
    rb"(?i:[a-z]:[\\/]{1,8}(?:Users|Documents and Settings))"
    rb"|(?<![\w./\\-])[\\/]{1,8}(?:Users|home|(?i:(?:(?:mnt|cygdrive)/)?[a-z]/Users))"
    rb")[\\/]{1,8}[.]?[\w@\x80-\xff-]"
)
CHUNK = 128 * 1024
OVERLAP = 256
REGULAR_MODES = {b"100644", b"100755"}
REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)


def trusted_git():
    if sys.platform == "win32":
        import ctypes

        # CSIDL_PROGRAM_FILES from the OS, not the caller's environment or PATH.
        buffer = ctypes.create_unicode_buffer(260)
        if ctypes.windll.shell32.SHGetFolderPathW(None, 0x26, None, 0, buffer) != 0:
            raise ValueError("could not locate Windows Program Files")
        executable = Path(buffer.value) / "Git" / "cmd" / "git.exe"
    else:
        executable = Path("/usr/bin/git")
    if not executable.is_absolute():
        raise ValueError("Git executable must be absolute")
    for path in (*reversed(executable.parents), executable):
        info = path.lstat()
        predicate = stat.S_ISREG if path == executable else stat.S_ISDIR
        if not predicate(info.st_mode) or getattr(info, "st_file_attributes", 0) & REPARSE:
            raise ValueError("unsafe Git installation path")
        if sys.platform != "win32" and (info.st_uid != 0 or info.st_mode & 0o022):
            raise ValueError("Git installation is not root-controlled")
    return executable


def git(executable, *args, cwd=None):
    return subprocess.run(
        [str(executable), "--no-replace-objects", *args], cwd=cwd, check=True,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ).stdout


def forbidden_path(path):
    for part in path.parts:
        name = part.rstrip(" .").casefold()
        if (
            not name or name in {".git", "tunnel-client", "skydive-sdk"}
            or name == ".env" or name.startswith(".env.")
            or name.endswith((".enc", ".key")) or "vault" in name
            or name.startswith("key" ".enc.")
        ):
            return True
    return False


def contains_marker(stream, size=None):
    tail = b""
    found = False
    while size is None or size > 0:
        chunk = stream.read(CHUNK if size is None else min(size, CHUNK))
        if not chunk:
            if size is not None:
                raise ValueError("incomplete index blob")
            break
        if size is not None:
            size -= len(chunk)
        if not found:
            # NUL stripping detects ASCII markers in Windows UTF-16 text too.
            window = tail + chunk.replace(b"\0", b"")
            found = MARKERS.search(window, 1 if len(tail) == OVERLAP else 0) is not None
            tail = window[-OVERLAP:]
    return found


def working_path(root, relative):
    current = root
    for i, part in enumerate(relative.parts):
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            return None  # An unstaged deletion still has an index blob to scan.
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & REPARSE:
            raise ValueError("symlink or reparse point refused")
        is_leaf = i == len(relative.parts) - 1
        predicate = stat.S_ISREG if is_leaf else stat.S_ISDIR
        if not predicate(info.st_mode):
            raise ValueError("non-regular path refused")
        if is_leaf:
            if info.st_nlink != 1:
                raise ValueError("hard-linked working copy refused")
            return current, info


def scan():
    executable = trusted_git()
    root = Path(git(executable, "rev-parse", "--show-toplevel").decode("utf-8").rstrip("\r\n"))
    entries = git(executable, "ls-files", "--stage", "-z", cwd=root).split(b"\0")[:-1]
    if not entries:
        raise ValueError("Git index has no files; stage the intended commit first")
    failures = 0
    with subprocess.Popen(
        [str(executable), "--no-replace-objects", "cat-file", "--batch"], cwd=root,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ) as blobs:
        for entry in entries:
            metadata, raw_path = entry.split(b"\t", 1)
            mode, object_id, stage = metadata.split()
            name = os.fsdecode(raw_path)
            relative = PurePosixPath(name)
            if (
                relative.is_absolute() or not relative.parts or ".." in relative.parts
                or "\\" in name or ":" in name or forbidden_path(relative)
                or MARKERS.search(raw_path)
            ):
                print("FAIL: prohibited path or secret-like filename (redacted)")
                failures += 1
                continue
            display = json.dumps(name)
            if mode not in REGULAR_MODES or stage != b"0":
                print(f"FAIL: non-regular or unmerged index entry: {display}")
                failures += 1
                continue
            if not re.fullmatch(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})", object_id):
                raise ValueError("invalid Git object identifier")
            blobs.stdin.write(object_id + b"\n")
            blobs.stdin.flush()
            header = blobs.stdout.readline().split()
            if len(header) != 3 or header[:2] != [object_id, b"blob"]:
                raise ValueError("could not verify an index blob")
            size = int(header[2])
            if size < 0:
                raise ValueError("invalid blob size")
            if contains_marker(blobs.stdout, size):
                print(f"FAIL: marker in index: {display}")
                failures += 1
            if blobs.stdout.read(1) != b"\n":
                raise ValueError("invalid index blob terminator")
            try:
                checked = working_path(root, relative)
                if checked is not None:
                    path, expected = checked
                    with path.open("rb") as handle:
                        # Check the opened file before reading any bytes.
                        opened = os.fstat(handle.fileno())
                        if (
                            not stat.S_ISREG(opened.st_mode)
                            or getattr(opened, "st_file_attributes", 0) & REPARSE
                            or opened.st_nlink != 1
                            or not os.path.samestat(expected, opened)
                        ):
                            raise ValueError("working copy changed before scanning")
                        if contains_marker(handle):
                            print(f"FAIL: marker in working tree: {display}")
                            failures += 1
            except (OSError, ValueError):
                print(f"FAIL: unsafe or unreadable working-tree path: {display}")
                failures += 1
        blobs.stdin.close()
        if blobs.wait() != 0:
            raise ValueError("Git blob scan did not complete")
    if failures:
        return 1
    print(f"PASS: scanned {len(entries)} Git index entries and their tracked working copies; no secret markers found.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(scan())
    except (OSError, subprocess.CalledProcessError, ValueError):
        print("FAIL: secret scan could not complete; check the Git index and repository access.")
        sys.exit(2)
