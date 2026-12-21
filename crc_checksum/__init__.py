"""Zero-dependency checksum library and verifier (stdlib only)."""
from .checksums import (  # noqa: F401
    ChecksumError,
    adler32,
    crc16_ccitt,
    crc32,
    crc32c,
    file_checksum,
    read_manifest,
    verify_manifest,
    write_manifest,
)

__version__ = "1.0.0"
