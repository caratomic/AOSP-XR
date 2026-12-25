#!/usr/bin/env python3
"""Offline unit tests for aosp_xr_install.py (zero device contact)."""
from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import aosp_xr_install as inst  # noqa: E402


class AospXrInstallTests(unittest.TestCase):
    def test_inactive_slot_default_and_active_refusal(self) -> None:
        self.assertEqual(inst.choose_target_slot("a"), "b")
        self.assertEqual(inst.choose_target_slot("b"), "a")
        self.assertEqual(inst.choose_target_slot("_a", "b"), "b")
        with self.assertRaises(ValueError):
            inst.choose_target_slot("a", "a")
        self.assertEqual(inst.choose_target_slot("a", "a", allow_active_slot=True), "a")

    def test_fastboot_version_gate(self) -> None:
        self.assertEqual(inst.parse_fastboot_major_version("fastboot version 36.0.0-123456\n"), 36)
        self.assertEqual(inst.parse_fastboot_major_version("fastboot version 28.0.2-debian\n"), 28)
        with self.assertRaises(ValueError):
            inst.parse_fastboot_major_version("unknown binary")

    def test_partition_allowlist_and_bootchain_refusal(self) -> None:
        self.assertEqual(inst.validate_flash_partition_name("system_a", "a"), "system")
        self.assertEqual(inst.validate_flash_partition_name("boot_b", "b"), "boot")
        with self.assertRaises(ValueError):
            inst.validate_flash_partition_name("boot_a", "b")
        for bad in ("abl_a", "xbl_a", "tz_a", "keymaster_a", "dtbo_a", "recovery_a", "persist_a", "misc_a", "userdata_a"):
            with self.assertRaises(ValueError):
                inst.validate_flash_partition_name(bad, "a")

    def test_dynamic_resize_shrink_first_and_budget_cap(self) -> None:
        cur = {
            "system_a": 2_000 * 1024 * 1024,
            "product_a": 2_000 * 1024 * 1024,
            "vendor_a": 2_000 * 1024 * 1024,
            "odm_a": 100 * 1024 * 1024,
        }
        desired = {
            "system": 2_500 * 1024 * 1024,
            "product": 1_300 * 1024 * 1024,
            "vendor": 2_200 * 1024 * 1024,
            "odm": 4 * 1024 * 1024,
        }
        order = inst.compute_dynamic_resize_order(cur, desired, "a")
        parts = [p for p, _ in order]
        self.assertLess(parts.index("product_a"), parts.index("system_a"))
        self.assertLess(parts.index("odm_a"), parts.index("vendor_a"))

        over_budget = dict(desired, system=4_000 * 1024 * 1024)
        with self.assertRaises(ValueError):
            inst.compute_dynamic_resize_order(cur, over_budget, "a")

    def test_logical_image_size_parses_android_sparse_header(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "sparse.img"
            # Android sparse header: magic, major=1, minor=0, file_hdr_sz=28, chunk_hdr_sz=12, blk_sz=4096, total_blks=1024
            sp.write_bytes(struct.pack("<IHHHHII", inst.SPARSE_MAGIC, 1, 0, 28, 12, 4096, 1024) + b"\x00" * 8)
            self.assertEqual(inst.logical_image_size(sp), 4096 * 1024)

    def test_build_flash_plan_safety_order_without_and_with_ram_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            imgs = {}
            for base in (*inst.DYNAMIC_PARTITIONS, *inst.STATIC_OS_PARTITIONS):
                p = tdp / f"{base}.img"
                with p.open("wb") as f:
                    sz = 1024 * 1024 * 1024 if base in ("system", "product", "vendor") else 4096 * 4
                    f.truncate(sz)
                imgs[base] = p

            # Without RAM dry run: vbmeta_a -> boot_a -> set_active a (slot switch is VERY LAST!).
            plan = inst.build_flash_plan(images=imgs, current_dynamic_sizes={}, target_slot="a")
            reboots = [op for op in plan if op.action == "reboot_fastboot"]
            self.assertEqual(len(reboots), 3)
            self.assertEqual([(op.stage, op.action, op.partition) for op in plan[-3:]], [
                ("bootloader", "flash", "vbmeta_a"),
                ("bootloader", "flash", "boot_a"),
                ("bootloader", "set_active", "a"),
            ])

            # With RAM dry run: vbmeta_a BEFORE set_active + ram_boot, then boot_a AFTER ram_boot.
            ram_img = tdp / "ram.img"
            ram_img.write_bytes(b"R" * 4096)
            plan_ram = inst.build_flash_plan(
                images=imgs, current_dynamic_sizes={}, target_slot="a", ram_dry_run_boot=ram_img
            )
            self.assertEqual([(op.stage, op.action, op.partition) for op in plan_ram[-4:]], [
                ("bootloader", "flash", "vbmeta_a"),
                ("bootloader", "set_active", "a"),
                ("bootloader", "ram_boot", None),
                ("bootloader", "flash", "boot_a"),
            ])

    def test_health_parser_and_mark_successful_cmd(self) -> None:
        self.assertEqual(
            inst.parse_boot_health_output("status=2 detail=dryrun_ready health_ok_storage_idle avb_ok startup=af26\n"),
            (2, "dryrun_ready", True),
        )
        self.assertEqual(
            inst.parse_boot_health_output("status=0 detail=marked_successful slot=0 avb_ok startup=af26\n"),
            (0, "marked_successful", True),
        )
        self.assertEqual(inst.parse_boot_health_output("status=12 detail=avb_bad\n"), (12, "avb_bad", False))
        with self.assertRaises(RuntimeError):
            inst.parse_boot_health_output("avb_ok without status field")
        cmd = inst.build_mark_successful_cmd()
        self.assertEqual(cmd[-2:], ["--mark-boot-successful", "--confirm-installed-boot"])

    def test_fresh_userdata_mke2fs_cmd_guard(self) -> None:
        cmd_m = inst.build_fresh_userdata_mke2fs_cmd(
            mke2fs_bin="/usr/bin/mke2fs",
            out_path=Path("/tmp/meta.simg"),
            partition="metadata",
            size_bytes=0x1000000,
        )
        self.assertIn("aosp_xr_meta", cmd_m)
        self.assertIn("^encrypt,^metadata_csum", cmd_m)
        self.assertIn("android_sparse", cmd_m)
        self.assertEqual(cmd_m[-1], str(0x1000000 // 4096))

        cmd_u = inst.build_fresh_userdata_mke2fs_cmd(
            mke2fs_bin="/usr/bin/mke2fs",
            out_path=Path("/tmp/data.simg"),
            partition="userdata",
            size_bytes=0x1A05200000,
        )
        self.assertIn("aosp_xr_data", cmd_u)
        self.assertEqual(cmd_u[-1], str(0x1A05200000 // 4096))

        with self.assertRaises(ValueError):
            inst.build_fresh_userdata_mke2fs_cmd(
                mke2fs_bin="mke2fs", out_path=Path("x"), partition="persist", size_bytes=4096
            )
        with self.assertRaises(ValueError):
            inst.build_fresh_userdata_mke2fs_cmd(
                mke2fs_bin="mke2fs", out_path=Path("x"), partition="userdata", size_bytes=4097
            )


if __name__ == "__main__":
    unittest.main()
