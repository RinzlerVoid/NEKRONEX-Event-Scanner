"""Strict, bounded validation for NEKRONEX Event Studio Minecraft mod JARs."""
from __future__ import annotations

import os
import re
import stat
import zipfile
from pathlib import PurePosixPath

MAX_EVENT_JAR_BYTES = 128 * 1024 * 1024
MAX_EXPANDED_BYTES = 200 * 1024 * 1024
MAX_MEMBER_BYTES = 180 * 1024 * 1024
MAX_ENTRIES = 20_000
MAX_COMPRESSION_RATIO = 1_000
READ_CHUNK_BYTES = 1024 * 1024


class ScanRejected(Exception):
    """The JAR is not a safe, structurally valid mod archive."""


def _validate_archive_member(info: zipfile.ZipInfo) -> None:
    name = info.filename
    if not name or "\\" in name or "\x00" in name or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise ScanRejected("JAR contains an invalid path")
    trimmed_name = name[:-1] if info.is_dir() and name.endswith("/") else name
    raw_parts = trimmed_name.split("/")
    path = PurePosixPath(name)
    if (path.is_absolute() or name.startswith("/") or ":" in name
            or any(part in ("", ".", "..") for part in raw_parts)):
        raise ScanRejected("JAR path traversal is not allowed")
    unix_mode = (info.external_attr >> 16) & 0xFFFF
    if stat.S_ISLNK(unix_mode):
        raise ScanRejected("JAR symbolic links are not allowed")
    if info.flag_bits & 0x1:
        raise ScanRejected("Encrypted JAR entries are not allowed")
    if info.file_size > MAX_MEMBER_BYTES:
        raise ScanRejected("JAR entry exceeds the 180 MiB expanded limit")
    if info.file_size and info.compress_size == 0:
        raise ScanRejected("JAR has an invalid compression ratio")
    if info.compress_size > 0 and info.file_size / info.compress_size > MAX_COMPRESSION_RATIO:
        raise ScanRejected("JAR compression ratio exceeds the safety limit")


def validate_event_jar(path: str, loader: str) -> str:
    """Validate ZIP structure and loader metadata without loading the whole JAR."""
    if loader not in {"fabric", "forge", "neoforge", "quilt"}:
        raise ScanRejected("Event loader is not supported")
    try:
        file_size = os.path.getsize(path)
    except OSError as exc:
        raise ScanRejected("JAR file is unavailable") from exc
    if file_size < 1 or file_size > MAX_EVENT_JAR_BYTES:
        raise ScanRejected("JAR exceeds the 128 MiB transfer limit")

    try:
        with zipfile.ZipFile(path, "r") as archive:
            entries = archive.infolist()
            if not entries or len(entries) > MAX_ENTRIES:
                raise ScanRejected("JAR is empty or contains too many entries")
            seen: set[str] = set()
            entry_names: set[str] = set()
            expanded_total = 0
            for info in entries:
                _validate_archive_member(info)
                normalized = info.filename.casefold()
                if normalized in seen:
                    raise ScanRejected("JAR contains duplicate entry names")
                seen.add(normalized)
                entry_names.add(info.filename)
                expanded_total += info.file_size
                if expanded_total > MAX_EXPANDED_BYTES:
                    raise ScanRejected("JAR expands beyond the 200 MiB safety limit")
                if info.is_dir():
                    continue
                actual = 0
                with archive.open(info, "r") as member:
                    while True:
                        chunk = member.read(READ_CHUNK_BYTES)
                        if not chunk:
                            break
                        actual += len(chunk)
                        if actual > info.file_size or actual > MAX_MEMBER_BYTES:
                            raise ScanRejected("A JAR entry exceeds its declared size")
                if actual != info.file_size:
                    raise ScanRejected("JAR contains a truncated entry")

            has_manifest = any(name.casefold() == "meta-inf/manifest.mf" for name in entry_names)
            has_fabric = any(name.casefold() == "fabric.mod.json" for name in entry_names)
            has_quilt = any(name.casefold() == "quilt.mod.json" for name in entry_names)
            has_forge = any(name.casefold() == "meta-inf/mods.toml" for name in entry_names)
            has_neoforge = any(name.casefold() == "meta-inf/neoforge.mods.toml" for name in entry_names)
            loader_metadata = {
                "fabric": has_fabric,
                "quilt": has_quilt or has_fabric,
                "forge": has_forge,
                "neoforge": has_neoforge or has_forge,
            }
            if not has_manifest or not loader_metadata[loader]:
                raise ScanRejected("JAR does not contain metadata for the event loader")
    except ScanRejected:
        raise
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, RuntimeError, EOFError) as exc:
        raise ScanRejected("JAR archive is corrupt or cannot be read safely") from exc
    return "application/java-archive"
