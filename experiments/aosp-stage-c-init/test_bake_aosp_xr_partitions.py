#!/usr/bin/env python3
"""Offline unit tests for bake_aosp_xr_partitions.py."""
from __future__ import annotations

import gzip
import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import bake_aosp_xr_partitions as bp  # noqa: E402


def _make_cpio_gz(items: list[tuple[str, bytes]]) -> bytes:
    out = bytearray()
    for idx, (name, data) in enumerate(items + [("TRAILER!!!", b"")], start=1):
        name_b = name.encode("utf-8") + b"\x00"
        fields = [0 if name == "TRAILER!!!" else idx, 0o100644, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name_b), 0]
        out += b"070701" + b"".join(f"{v:08x}".encode("ascii") for v in fields) + name_b
        out += bytes((-len(out)) % 4)
        out += data
        out += bytes((-len(out)) % 4)
    return gzip.compress(bytes(out), mtime=0)


class BakeAospXrPartitionsTests(unittest.TestCase):
    def test_remediate_vendor_sepolicy_exact_52_lines_and_vive_types(self) -> None:
        orig = "\n".join(sorted(bp.VENDOR_965_NEVERALLOW_STRIP_LINES) + ["(allow kept_domain kept_type (file (read)))"])
        out, count = bp.remediate_vendor_sepolicy_cil(orig)
        self.assertEqual(count, 52)
        self.assertIn("(type vive_calibration_config_file)", out)
        self.assertIn("(type vive_htc_mfg_calib_file)", out)
        self.assertIn("(type vive_ipd_driver_device)", out)
        self.assertIn("(allow kept_domain kept_type (file (read)))", out)
        self.assertNotIn("".join(("po", "ca", "_")), out.lower())

        # Missing one required strip line must fail closed.
        missing_one = "\n".join(sorted(bp.VENDOR_965_NEVERALLOW_STRIP_LINES)[:-1])
        with self.assertRaises(ValueError):
            bp.remediate_vendor_sepolicy_cil(missing_one)

    def test_file_contexts_and_props_patches_zero_brand(self) -> None:
        pfc = bp.patch_plat_file_contexts("/system u:object_r:system_file:s0\n")
        vfc = bp.patch_vendor_file_contexts("/vendor u:object_r:vendor_file:s0\n")
        self.assertIn("public\\.libraries-vive-wave\\.txt", pfc)
        self.assertIn("vive_calibration_config_file", vfc)
        self.assertIn("vive_htc_mfg_calib_file", vfc)
        self.assertIn("vive_ipd_driver_device", vfc)

        vdef = bp.patch_vendor_default_prop(
            "ro.vndk.version=30\nro.zygote=zygote64_32\nro.surface_flinger.has_HDR_display=true\n"
        )
        self.assertIn("ro.zygote=zygote64\n", vdef)
        self.assertIn("ro.surface_flinger.has_HDR_display=false\n", vdef)
        self.assertIn("ro.apex.updatable=true\n", vdef)

        vb = bp.patch_64bit_abilist_prop(
            "ro.vendor.product.cpu.abilist=arm64-v8a,armeabi-v7a,armeabi\nro.vendor.product.cpu.abilist32=armeabi-v7a,armeabi\n",
            "vendor",
        )
        self.assertIn("ro.vendor.product.cpu.abilist=arm64-v8a\n", vb)
        self.assertIn("ro.vendor.product.cpu.abilist32=\n", vb)

        mixer = bp.patch_mixer_paths_stereo_safe(
            '<mixer>\n    <path name="speaker-safe">\n        <path name="speaker-mono"/>\n    </path>\n</mixer>\n'
        )
        self.assertIn('<path name="speaker"/>', mixer)

        cg = json.loads(
            bp.patch_cgroups_optional_freezer('{"Cgroups2":{"Controllers":[{"Controller":"freezer","Optional":false}]}}')
        )
        self.assertTrue(cg["Cgroups2"]["Controllers"][0]["Optional"])

        fcm = bp.patch_device_fcm_qti_hals("<compatibility-matrix>\n</compatibility-matrix>\n")
        self.assertIn("vendor.qti.hardware.display.composer", fcm)

    def test_audit_strict_secilc_output(self) -> None:
        ok0 = bp.audit_strict_secilc_output(0, "")
        self.assertEqual(ok0["vendor_allow_violations"], 0)

        llkd_block = (
            "neverallow check failed at /tmp/se/vendor_sepolicy_stage_c.cil:10\n"
            "  (neverallow base_typeattr_1 domain (process (ptrace)))\n"
            "    <root>\n"
            "    allow at /tmp/se/00_plat.cil:99\n"
            "      (allow llkd domain (process (ptrace)))\n\n"
            "Failed to generate binary\n"
            "Failed to build policydb\n"
        )
        res = bp.audit_strict_secilc_output(255, llkd_block)
        self.assertEqual(res["vendor_allow_violations"], 0)
        self.assertEqual(res["cross_version_neverallow_total"], 1)

        bad_vendor_allow = llkd_block.replace("00_plat.cil:99", "vendor_sepolicy_stage_c.cil:99")
        with self.assertRaises(RuntimeError):
            bp.audit_strict_secilc_output(255, bad_vendor_allow)

    def test_extract_sdk_ramdisk_assets_and_resolve_images(self) -> None:
        rd_gz = _make_cpio_gz(
            [
                ("init", b"\x7fELFinit14"),
                ("avb/q-gsi.avbpubkey", b"QKEY"),
                ("avb/r-gsi.avbpubkey", b"RKEY"),
                ("avb/s-gsi.avbpubkey", b"SKEY"),
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "rd"
            found = bp.extract_sdk_ramdisk_assets(rd_gz, out)
            self.assertEqual(len(found), 4)
            self.assertEqual((out / "init.stock").read_bytes(), b"\x7fELFinit14")
            self.assertEqual((out / "gsi/s-gsi.avbpubkey").read_bytes(), b"SKEY")

            htc_dir = Path(td) / "htc"
            htc_dir.mkdir()
            (htc_dir / "vendor-2.0.999.965.img").write_bytes(b"v")
            self.assertEqual(bp.resolve_htc_965_image(htc_dir, None, "vendor"), (htc_dir / "vendor-2.0.999.965.img").resolve())

    def test_decompress_lz4_legacy_pure_python(self) -> None:
        # 6 literals "ABCDAB" + match(offset=4, len=4 -> "CDAB") => "ABCDABCDAB"
        blk = bytes([0x60]) + b"ABCDAB" + bytes([0x04, 0x00])
        stream = b"\x02\x21\x4c\x18" + len(blk).to_bytes(4, "little") + blk
        self.assertEqual(bp.decompress_lz4_legacy(stream), b"ABCDABCDAB")

    def test_resolve_ambiguous_slots_and_ikconfig_header_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            (tdp / "vendor_a.img").write_bytes(b"a")
            (tdp / "vendor_b.img").write_bytes(b"b")
            with self.assertRaises(ValueError):
                bp.resolve_htc_965_image(tdp, None, "vendor")
            bad_boot = tdp / "bad_boot.img"
            bad_boot.write_bytes(b"NOT_BOOT" + b"\x00" * 4096)
            with self.assertRaises(ValueError):
                bp.extract_ikconfig_from_boot(bad_boot, tdp / "out.cfg")

            # Valid synthetic boot v2 with Linux version + IKCONFIG payload.
            cfg_gz = gzip.compress(b"CONFIG_ARM64=y\nCONFIG_DM_VERITY=y\n", mtime=0)
            kern = b"Linux version 4.19.157-perf (test) " + b"IKCFG_ST" + cfg_gz + b"IKCFG_ED"
            hdr = bytearray(4096)
            hdr[0:8] = b"ANDROID!"
            hdr[8:12] = len(kern).to_bytes(4, "little")
            hdr[36:40] = (4096).to_bytes(4, "little")
            hdr[40:44] = (2).to_bytes(4, "little")
            good_boot = tdp / "good_boot.img"
            good_boot.write_bytes(bytes(hdr) + kern)
            lines, kver = bp.extract_ikconfig_from_boot(good_boot, tdp / "good.cfg")
            self.assertEqual(lines, 2)
            self.assertEqual(kver, "4.19.157")


if __name__ == "__main__":
    unittest.main()
