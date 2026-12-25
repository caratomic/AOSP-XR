#!/usr/bin/env python3
"""Offline unit tests for extract_vive_965.py (zero network/device access)."""
from __future__ import annotations

import bz2
import hashlib
import lzma
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import extract_vive_965 as ex  # noqa: E402


def _enc_varint(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _enc_field_varint(num: int, val: int) -> bytes:
    return _enc_varint((num << 3) | 0) + _enc_varint(val)


def _enc_field_bytes(num: int, data: bytes) -> bytes:
    return _enc_varint((num << 3) | 2) + _enc_varint(len(data)) + data


def _enc_extent(start_block: int, num_blocks: int) -> bytes:
    return _enc_field_varint(1, start_block) + _enc_field_varint(2, num_blocks)


class ExtractVive965Tests(unittest.TestCase):
    def test_partition_allowlist_and_bootchain_denylist(self) -> None:
        self.assertEqual(
            ex.validate_requested_partitions(["boot", "vendor", "odm", "boot"]),
            ["boot", "vendor", "odm"],
        )
        for forbidden in ("abl", "abl_a", "xbl_b", "tz", "keymaster", "devinfo", "persist", "htc_mfg", "misc", "userdata"):
            with self.assertRaises(ValueError, msg=f"Should reject {forbidden}"):
                ex.validate_requested_partitions([forbidden])
        with self.assertRaises(ValueError):
            ex.validate_requested_partitions(["system"])
        with self.assertRaises(ValueError):
            ex.validate_requested_partitions([])

    def test_synthetic_crau_v2_reconstruct_replace_copy_zero_xz_bz2(self) -> None:
        bs = 4096
        blk0_src = b"S0" * (bs // 2)
        blk1_new = b"B1" * (bs // 2)
        blk2_new = b"X2" * (bs // 2)
        blk3_zero = bytes(bs)
        src_img = blk0_src + bytes(bs)
        want_img = blk0_src + blk1_new + blk2_new + blk3_zero

        bz_blob = bz2.compress(blk1_new)
        xz_blob = lzma.compress(blk2_new)
        data_stream = bz_blob + xz_blob

        op_copy = (
            _enc_field_varint(1, ex.OP_SOURCE_COPY)
            + _enc_field_bytes(4, _enc_extent(0, 1))
            + _enc_field_bytes(6, _enc_extent(0, 1))
            + _enc_field_bytes(9, hashlib.sha256(blk0_src).digest())
        )
        op_bz = (
            _enc_field_varint(1, ex.OP_REPLACE_BZ)
            + _enc_field_varint(2, 0)
            + _enc_field_varint(3, len(bz_blob))
            + _enc_field_bytes(6, _enc_extent(1, 1))
            + _enc_field_bytes(8, hashlib.sha256(bz_blob).digest())
        )
        op_xz = (
            _enc_field_varint(1, ex.OP_REPLACE_XZ)
            + _enc_field_varint(2, len(bz_blob))
            + _enc_field_varint(3, len(xz_blob))
            + _enc_field_bytes(6, _enc_extent(2, 1))
            + _enc_field_bytes(8, hashlib.sha256(xz_blob).digest())
        )
        op_zero = _enc_field_varint(1, ex.OP_ZERO) + _enc_field_bytes(6, _enc_extent(3, 1))

        old_info = _enc_field_varint(1, len(src_img)) + _enc_field_bytes(2, hashlib.sha256(src_img).digest())
        new_info = _enc_field_varint(1, len(want_img)) + _enc_field_bytes(2, hashlib.sha256(want_img).digest())
        part_odm = (
            _enc_field_bytes(1, b"odm")
            + _enc_field_bytes(6, old_info)
            + _enc_field_bytes(7, new_info)
            + _enc_field_bytes(8, op_copy)
            + _enc_field_bytes(8, op_bz)
            + _enc_field_bytes(8, op_xz)
            + _enc_field_bytes(8, op_zero)
        )
        manifest = _enc_field_varint(3, bs) + _enc_field_bytes(13, part_odm)
        payload = struct.pack(">4sQQI", b"CrAU", 2, len(manifest), 0) + manifest + data_stream

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            src_dir = tdp / "src"
            out_dir = tdp / "out"
            src_dir.mkdir()
            (src_dir / "odm.img").write_bytes(src_img)
            ota_zip = tdp / "synthetic.zip"
            with zipfile.ZipFile(ota_zip, "w", compression=zipfile.ZIP_STORED) as zf:
                zf.writestr("payload.bin", payload)

            rep = ex.reconstruct_partitions_from_ota(
                ota_zip=ota_zip,
                source_dir=src_dir,
                out_dir=out_dir,
                partitions=["odm"],
                verify_auth=False,
            )
            self.assertEqual((out_dir / "odm.img").read_bytes(), want_img)
            self.assertTrue(rep["partitions"][0]["hash_matches"])

            # Corrupt source image must fail closed before writing output.
            (out_dir / "odm.img").unlink()
            (src_dir / "odm.img").write_bytes(b"\xff" + src_img[1:])
            with self.assertRaises(ValueError):
                ex.reconstruct_partitions_from_ota(
                    ota_zip=ota_zip,
                    source_dir=src_dir,
                    out_dir=out_dir,
                    partitions=["odm"],
                    verify_auth=False,
                )

    def test_zip_comment_eocd_polyglot_attack_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            zpath = Path(td) / "polyglot.zip"
            with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_STORED) as zf:
                zf.writestr("payload.bin", b"A" * 64)
            raw = bytearray(zpath.read_bytes())
            # Append a comment containing a nested fake PK\x05\x06 EOCD + Android 0xFFFF footer.
            fake_comment = b"PK\x05\x06" + b"\x00" * 18 + b"DER_SIG"
            comment_size = len(fake_comment) + 6
            footer = struct.pack("<H2sH", len(b"DER_SIG") + 6, b"\xff\xff", comment_size)
            # Patch real EOCD comment_len (last 2 bytes of raw) and append comment+footer.
            raw[-2:] = struct.pack("<H", comment_size)
            zpath.write_bytes(bytes(raw) + fake_comment + footer)
            with self.assertRaises(ValueError):
                ex.extract_zip_eocd_cms_signature(zpath)

    def test_varint_overflow_and_bounded_decompression_bomb_rejected(self) -> None:
        with self.assertRaises(ValueError):
            ex.parse_proto_fields(b"\x80" * 12 + b"\x01")
        bomb = bz2.compress(b"Z" * 16384)
        with self.assertRaises(ValueError):
            ex._bounded_decompress(bz2.BZ2Decompressor(), bomb, 4096, "bomb")


if __name__ == "__main__":
    unittest.main()
