"""CLI for crc-checksum (stdlib only)."""
from __future__ import annotations

import argparse
import json
import sys

from crc_checksum.checksums import (
    ALGOS,
    ChecksumError,
    adler32,
    crc16_ccitt,
    crc32,
    crc32c,
    file_checksum,
    verify_manifest,
    write_manifest,
)

ALL_ALGOS = ["crc32", "crc32c", "adler32", "crc16"]


def _text_checksums(data):
    return {
        "crc32": format(crc32(data), "08x"),
        "crc32c": format(crc32c(data), "08x"),
        "adler32": format(adler32(data), "08x"),
        "crc16": format(crc16_ccitt(data), "04x"),
    }


def build_parser():
    parser = argparse.ArgumentParser(prog="crc-checksum", description="CRC32C/CRC32/Adler-32 checksums and manifest verification.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("checksum")
    p.add_argument("--path", default=None)
    p.add_argument("--text", default=None)
    p.add_argument("--algo", default="crc32c",
                   choices=["crc32", "crc32c", "adler32", "crc16", "sha256", "sha1", "md5", "all"])
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("manifest")
    p.add_argument("--dir", required=True)
    p.add_argument("--algo", default="sha256",
                   choices=["sha256", "sha1", "md5", "crc32", "crc32c", "adler32", "crc16"])
    p.add_argument("--out", required=True)

    p = sub.add_parser("verify")
    p.add_argument("--manifest", required=True)
    p.add_argument("--algo", default="sha256",
                   choices=["sha256", "sha1", "md5", "crc32", "crc32c", "adler32", "crc16"])
    p.add_argument("--json", action="store_true")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "checksum":
            if args.text is not None:
                data = args.text.encode("utf-8")
                if args.algo == "all":
                    result = _text_checksums(data)
                elif args.algo in ALL_ALGOS:
                    result = {args.algo: _text_checksums(data)[args.algo]}
                else:
                    import hashlib

                    result = {args.algo: hashlib.new(args.algo, data).hexdigest()}
            elif args.path is not None:
                if args.algo == "all":
                    result = {algo: file_checksum(args.path, algo) for algo in ALL_ALGOS + ["sha256"]}
                else:
                    result = {args.algo: file_checksum(args.path, args.algo)}
            else:
                raise ChecksumError("pass --path or --text")
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                for algo, digest in result.items():
                    print(f"{algo}: {digest}")
            return 0
        if args.command == "manifest":
            info = write_manifest(args.dir, args.algo, args.out)
            print(f"wrote {info['entries']} entries ({info['algo']}) -> {info['out']}")
            return 0
        if args.command == "verify":
            report = verify_manifest(args.manifest, algo=args.algo)
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                for row in report["results"]:
                    mark = "OK" if row["status"] == "ok" else row["status"].upper()
                    print(f"{mark}\t{row['path']}")
                print(f"{report['entries'] - report['failed']}/{report['entries']} ok")
            return 0 if report["ok"] else 1
    except (OSError, ChecksumError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
