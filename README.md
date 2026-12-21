# crc-checksum

Zero-dependency **checksum library and verifier** (Python 3.8+ stdlib only):
CRC32 (IEEE/zlib), **CRC32C (Castagnoli)**, CRC16 (CCITT), Adler-32, simple
rolling checksums, and a streaming file verifier with a `sha256sum`-style
manifest format.

CRC32C matters because it's the checksum used by ext4, ZFS, iSCSI, RocksDB
and NVMe — Python's `zlib.crc32` is CRC32 (IEEE), not CRC32C. This tool gives
you CRC32C without installing `google-crc32c` or `crcmod`.

## Usage

```bash
python -m crc_checksum checksum --path data.bin --algo crc32c
python -m crc_checksum checksum --path data.bin --algo all --json
python -m crc_checksum checksum --text "hello" --algo crc32c

# write and verify a manifest ("<hex>  <path>" lines)
python -m crc_checksum manifest --dir ./files --algo sha256 --out checksums.txt
python -m crc_checksum verify --manifest checksums.txt
```

## Algorithm notes (with test vectors verified in tests)

- **CRC32** (IEEE, ref in/out, poly 0xEDB88320, init/xorout 0xFFFFFFFF):
  `"123456789"` → `0xCBF43926`.
- **CRC32C** (Castagnoli, ref in/out, poly 0x82F63B78): `"123456789"` →
  `0xE3069283`. (Known vector from RFC 3720 / iSCSI.)
- **CRC16-CCITT-FALSE** (poly 0x1021, init 0xFFFF, no reflection, xorout 0):
  `"123456789"` → `0x29B1`.
- **Adler-32** (RFC 1950): `"123456789"` → `0x091E01DE`.

All are implemented with 256-entry lookup tables built at import, processed
in 64 KiB streaming chunks.

## Honest scope

- These are error-detection checksums, not cryptographic hashes; CRC32C can
  be forged easily and must not be used for security.
- `verify` checks only files listed in the manifest (relative to the manifest
  directory); missing/extra files aren't flagged.
- Default table-driven implementation, not hardware-accelerated (SSE4.2); for
  large files Python hashlib SHA-256 is still likely faster for hashing, while
  these CRCs are pure Python and slower per byte than `zlib.crc32`.

## Tests

```bash
python -m unittest discover -s tests -v
```

Tests check each algorithm against the standard `"123456789"` vectors and
known empty-input values, streaming chunk-boundary consistency, manifest
write/verify round-trip with tamper detection, and CLI exit codes.

## License

MIT
