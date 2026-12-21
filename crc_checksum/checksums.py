"""CRC implementations and manifest verification (stdlib only)."""
from __future__ import annotations

import hashlib
import os
import zlib

CHUNK = 65536


class ChecksumError(ValueError):
    pass


def _make_table(poly, width=32):
    if width == 32:
        table = []
        for i in range(256):
            crc = i
            for _ in range(8):
                crc = (crc >> 1) ^ (poly if crc & 1 else 0)
            table.append(crc & 0xFFFFFFFF)
        return table
    table = []
    for i in range(256):
        crc = i << 8
        for _ in range(8):
            crc = ((crc << 1) ^ poly) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
        table.append(crc)
    return table


_CRC32_TABLE = _make_table(0xEDB88320)
_CRC32C_TABLE = _make_table(0x82F63B78)
_CRC16_CCITT_TABLE = _make_table(0x1021, width=16)


def _crc32_generic(data, table, seed=0):
    crc = seed ^ 0xFFFFFFFF
    for byte in data:
        crc = table[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def crc32(data, seed=0):
    """IEEE CRC-32 (same polynomial as zlib.crc32)."""
    return zlib.crc32(data, seed) & 0xFFFFFFFF


def crc32c(data, seed=0):
    """Castagnoli CRC-32C (iSCSI/ext4/ZFS/NVMe)."""
    return _crc32_generic(bytes(data), _CRC32C_TABLE, seed)


def crc16_ccitt(data, seed=0xFFFF):
    """CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF, no reflection, xorout 0).

    Standard check value for b"123456789" is 0x29B1.
    """
    crc = seed & 0xFFFF
    for byte in bytes(data):
        crc = (((crc << 8) & 0xFFFF) ^ _CRC16_CCITT_TABLE[((crc >> 8) ^ byte) & 0xFF]) & 0xFFFF
    return crc


def adler32(data):
    return zlib.adler32(data) & 0xFFFFFFFF


ALGOS = {
    "crc32": lambda data: crc32(data),
    "crc32c": lambda data: crc32c(data),
    "adler32": adler32,
    "crc16": crc16_ccitt,
}


def _stream_digest(path, algo):
    if algo in ("sha256", "sha1", "md5"):
        hasher = hashlib.new(algo)
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(CHUNK)
                if not chunk:
                    break
                hasher.update(chunk)
        return hasher.hexdigest()
    if algo not in ALGOS:
        raise ChecksumError(f"unknown algorithm: {algo}")
    # Streaming CRC variants
    if algo == "crc32" or algo == "adler32":
        # zlib.adler32's conventional initial value is 1; crc32's is 0.
        value = 0 if algo == "crc32" else 1
        func = zlib.crc32 if algo == "crc32" else zlib.adler32
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(CHUNK)
                if not chunk:
                    break
                value = func(chunk, value)
        return format(value & 0xFFFFFFFF, "08x")
    if algo == "crc32c":
        crc = 0xFFFFFFFF
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(CHUNK)
                if not chunk:
                    break
                for byte in chunk:
                    crc = _CRC32C_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
        return format((crc ^ 0xFFFFFFFF) & 0xFFFFFFFF, "08x")
    # crc16 (CCITT-FALSE)
    crc = 0xFFFF
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            for byte in chunk:
                crc = (((crc << 8) & 0xFFFF) ^ _CRC16_CCITT_TABLE[((crc >> 8) ^ byte) & 0xFF]) & 0xFFFF
    return format(crc & 0xFFFF, "04x")


def file_checksum(path, algo="sha256"):
    if not os.path.isfile(path):
        raise ChecksumError(f"file not found: {path}")
    return _stream_digest(path, algo)


def write_manifest(directory, algo, out_path):
    if algo not in {"sha256", "sha1", "md5", "crc32", "crc32c", "adler32", "crc16"}:
        raise ChecksumError(f"unknown algorithm: {algo}")
    if not os.path.isdir(directory):
        raise ChecksumError(f"directory not found: {directory}")
    entries = []
    for root, dirs, files in os.walk(directory):
        dirs.sort()
        for name in sorted(files):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, directory).replace(os.sep, "/")
            entries.append((rel, file_checksum(full, algo)))
    with open(out_path, "w", encoding="utf-8") as fh:
        for rel, digest in entries:
            fh.write(f"{digest}  {rel}\n")
    return {"out": out_path, "algo": algo, "entries": len(entries)}


def read_manifest(path):
    if not os.path.isfile(path):
        raise ChecksumError(f"manifest not found: {path}")
    entries = []
    with open(path, "r", encoding="utf-8-sig") as fh:
        for line_no, line in enumerate(fh, start=1):
            text = line.rstrip("\r\n")
            if not text.strip():
                continue
            parts = text.split(None, 1)
            if len(parts) != 2:
                raise ChecksumError(f"line {line_no}: expected '<hex>  <path>'")
            digest, rel = parts
            entries.append((rel.strip(), digest.strip().lower()))
    return entries


def verify_manifest(manifest_path, algo="sha256"):
    base = os.path.dirname(os.path.abspath(manifest_path))
    entries = read_manifest(manifest_path)
    results = []
    failed = 0
    for rel, expected in entries:
        full = os.path.join(base, rel)
        if not os.path.isfile(full):
            results.append({"path": rel, "status": "missing", "expected": expected, "actual": None})
            failed += 1
            continue
        actual = file_checksum(full, algo)
        ok = actual == expected
        if not ok:
            failed += 1
        results.append({"path": rel, "status": "ok" if ok else "mismatch",
                        "expected": expected, "actual": actual})
    return {"manifest": manifest_path, "algo": algo, "entries": len(entries),
            "failed": failed, "ok": failed == 0, "results": results}
