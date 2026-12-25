#!/usr/bin/env python3
"""Unit tests for prepare_aosp_config.py and config_patch_spec.json integrity."""
from __future__ import annotations

import hashlib
import json
import re
import sys
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import aosp_xr_build as axr
import prepare_aosp_config as pac


class PrepareConfigUnitTests(unittest.TestCase):
    def test_byte_patch_happy_and_fail_closed(self) -> None:
        src = b"\x00\x11\x22\x33\x44\x55\x66\x77"
        dst = b"\x00\xAA\xBB\x33\x44\xCC\x66\x77"
        entry = {
            "dest": "demo.so",
            "source_sha256": hashlib.sha256(src).hexdigest(),
            "target_sha256": hashlib.sha256(dst).hexdigest(),
            "runs": [
                {"offset": 1, "old": "1122", "new": "aabb"},
                {"offset": 5, "old": "55", "new": "cc"},
            ],
        }
        self.assertEqual(pac.apply_byte_patch(src, entry), dst)

        # Wrong source digest fails closed
        with self.assertRaises(ValueError):
            pac.apply_byte_patch(b"\xff" + src[1:], entry)

        # Wrong pre-image bytes fails closed
        bad_run = dict(entry, runs=[{"offset": 1, "old": "9999", "new": "aabb"}])
        with self.assertRaises(ValueError):
            pac.apply_byte_patch(src, bad_run)

        # Wrong target digest fails closed
        bad_target = dict(entry, target_sha256="0" * 64)
        with self.assertRaises(ValueError):
            pac.apply_byte_patch(src, bad_target)

    def test_text_patch_happy_and_fail_closed(self) -> None:
        src = b"line0\nline1\nline2\nline3\n"
        dst = b"line0\nLINE1_NEW\nINSERTED\nline3\n"
        entry = {
            "dest": "demo.prop",
            "source_sha256": hashlib.sha256(src).hexdigest(),
            "target_sha256": hashlib.sha256(dst).hexdigest(),
            "ops": [
                {"op": "replace", "i1": 1, "i2": 3, "lines": ["LINE1_NEW\n", "INSERTED\n"]},
            ],
        }
        self.assertEqual(pac.apply_text_patch(src, entry), dst)

        with self.assertRaises(ValueError):
            pac.apply_text_patch(b"other\n", entry)

        with self.assertRaises(ValueError):
            pac.apply_text_patch(src, dict(entry, target_sha256="f" * 64))

    def test_spec_schema_and_zero_brand_integrity(self) -> None:
        raw = pac.DEFAULT_SPEC_PATH.read_bytes()
        brand_re = re.compile(b"".join((b"po", b"ca")), re.IGNORECASE)
        self.assertIsNone(brand_re.search(raw))
        spec = json.loads(raw.decode("utf-8"))
        self.assertEqual(spec["schema_version"], 1)
        exact_dests = [e["dest"] for e in spec["exact"]]
        byte_dests = [e["dest"] for e in spec["byte_patches"]]
        text_dests = [e["dest"] for e in spec["text_patches"]]
        all_upstream = exact_dests + byte_dests + text_dests
        self.assertEqual(len(all_upstream), len(set(all_upstream)), "Duplicate dest in config_patch_spec.json")

        file_attrs = spec["manifest_template"]["file_attrs"]
        for d in all_upstream:
            self.assertIn(d, file_attrs, f"Upstream dest {d!r} missing from manifest_template.file_attrs")
        self.assertIn("vive_optics_init", file_attrs)
        self.assertEqual(len(file_attrs), 73)
        self.assertEqual(len(exact_dests), 7)
        self.assertEqual(len(byte_dests), 10)
        self.assertEqual(len(text_dests), 16)

    def test_unified_cli_exposes_prepare_config(self) -> None:
        self.assertIn("prepare-config", axr.SUBCOMMANDS)


if __name__ == "__main__":
    unittest.main()
