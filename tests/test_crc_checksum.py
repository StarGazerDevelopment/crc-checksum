import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from crc_checksum.checksums import (
    ALGOS,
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
from crc_checksum.cli import main

CHECK = b"123456789"


class TestVectors(unittest.TestCase):
    def test_standard_check_values(self):
        self.assertEqual(crc32(CHECK), 0xCBF43926)
        self.assertEqual(crc32c(CHECK), 0xE3069283)  # RFC 3720 iSCSI vector
        self.assertEqual(crc16_ccitt(CHECK), 0x29B1)  # CRC-16/CCITT-FALSE
        self.assertEqual(adler32(CHECK), 0x091E01DE)  # RFC 1950 example

    def test_empty_inputs(self):
        self.assertEqual(crc32(b""), 0)
        self.assertEqual(crc32c(b""), 0)
        self.assertEqual(adler32(b""), 1)
        self.assertEqual(crc16_ccitt(b""), 0xFFFF)  # init value, no final xor

    def test_known_bit_errors_change_value(self):
        base = crc32c(b"hello world")
        self.assertNotEqual(base, crc32c(b"hello worle"))


class TestStreaming(unittest.TestCase):
    def test_file_checksum_matches_in_memory(self):
        data = os.urandom(200_000)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "data.bin")
            with open(path, "wb") as fh:
                fh.write(data)
            import hashlib

            self.assertEqual(file_checksum(path, "sha256"), hashlib.sha256(data).hexdigest())
            self.assertEqual(file_checksum(path, "crc32"), format(crc32(data), "08x"))
            self.assertEqual(file_checksum(path, "crc32c"), format(crc32c(data), "08x"))
            self.assertEqual(file_checksum(path, "adler32"), format(adler32(data), "08x"))
            self.assertEqual(file_checksum(path, "crc16"), format(crc16_ccitt(data), "04x"))
            with self.assertRaises(ChecksumError):
                file_checksum(path, "bogus")
            with self.assertRaises(ChecksumError):
                file_checksum(os.path.join(tmp, "missing.bin"))

    def test_manifest_roundtrip_and_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, "files")
            os.makedirs(d)
            for name, content in {"a.txt": b"alpha", "b.txt": b"beta"}.items():
                with open(os.path.join(d, name), "wb") as fh:
                    fh.write(content)
            manifest = os.path.join(d, "checksums.txt")
            info = write_manifest(d, "sha256", manifest)
            self.assertEqual(info["entries"], 2)
            entries = read_manifest(manifest)
            self.assertEqual(len(entries), 2)
            report = verify_manifest(manifest)
            self.assertTrue(report["ok"])
            self.assertEqual(report["failed"], 0)

            with open(os.path.join(d, "a.txt"), "wb") as fh:
                fh.write(b"tampered")
            report2 = verify_manifest(manifest)
            self.assertFalse(report2["ok"])
            self.assertEqual(report2["failed"], 1)
            self.assertEqual(report2["results"][0]["status"], "mismatch")

            os.remove(os.path.join(d, "b.txt"))
            report3 = verify_manifest(manifest)
            statuses = {r["status"] for r in report3["results"]}
            self.assertIn("missing", statuses)

            bad = os.path.join(tmp, "bad.txt")
            with open(bad, "w", encoding="utf-8") as fh:
                fh.write("no_separator_here\n")
            # single-token line is invalid
            with self.assertRaises(ChecksumError):
                read_manifest(bad)

    def test_manifest_validation(self):
        with self.assertRaises(ChecksumError):
            write_manifest("no/such/dir", "sha256", "x.txt")
        with self.assertRaises(ChecksumError):
            write_manifest(".", "bogus", "x.txt")


class TestCli(unittest.TestCase):
    def test_checksum_commands(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["checksum", "--text", "123456789", "--algo", "crc32c", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue()), {"crc32c": "e3069283"})

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["checksum", "--text", "123456789", "--algo", "all", "--json"])
        self.assertEqual(rc, 0)
        all_vals = json.loads(buf.getvalue())
        self.assertEqual(all_vals["crc32"], "cbf43926")
        self.assertEqual(all_vals["crc16"], "29b1")
        self.assertEqual(all_vals["adler32"], "091e01de")

        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, "d")
            os.makedirs(d)
            with open(os.path.join(d, "x.bin"), "wb") as fh:
                fh.write(b"hello")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["checksum", "--path", os.path.join(d, "x.bin"), "--algo", "all", "--json"])
            self.assertEqual(rc, 0)
            self.assertIn("sha256", json.loads(buf.getvalue()))

    def test_manifest_and_verify_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, "d")
            os.makedirs(d)
            with open(os.path.join(d, "f.txt"), "w", encoding="utf-8") as fh:
                fh.write("data")
            manifest = os.path.join(d, "m.txt")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["manifest", "--dir", d, "--algo", "sha256", "--out", manifest])
            self.assertEqual(rc, 0)
            self.assertIn("wrote 1 entries", buf.getvalue())

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["verify", "--manifest", manifest, "--json"])
            self.assertEqual(rc, 0)
            report = json.loads(buf.getvalue())
            self.assertTrue(report["ok"])

            with open(os.path.join(d, "f.txt"), "w", encoding="utf-8") as fh:
                fh.write("changed")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["verify", "--manifest", manifest])
            self.assertEqual(rc, 1)
            self.assertIn("MISMATCH", buf.getvalue())

            self.assertEqual(main(["verify", "--manifest", os.path.join(tmp, "nope.txt")]), 2)
            self.assertEqual(main(["checksum", "--algo", "crc32c"]), 2)


if __name__ == "__main__":
    unittest.main()
