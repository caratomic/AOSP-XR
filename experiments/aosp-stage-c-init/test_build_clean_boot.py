import base64
import hashlib
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_clean_boot as bcb


class BuildCleanBootTests(unittest.TestCase):
    def test_sp4_roundtrip_and_corruption_rejected(self):
        raw = bytearray(16384)
        raw[4096:4112] = b"AOSP_XR_SP4_TEST"
        raw[12288:12296] = b"\x01\x02\x03\x04\x05\x06\x07\x08"
        packed = bcb.pack_sp4(bytes(raw))
        self.assertTrue(packed.startswith(b"P4SP"))
        self.assertLess(len(packed), len(raw))
        self.assertEqual(bcb.unpack_sp4(packed), bytes(raw))

        with self.assertRaises(ValueError):
            bcb.unpack_sp4(b"XXXX" + packed[4:])
        with self.assertRaises(ValueError):
            bcb.unpack_sp4(packed + b"\x00")

    def test_cpio_roundtrip_and_ramdisk_assembly(self):
        gsi = {
            "q-gsi.avbpubkey": b"Q" * 1032,
            "r-gsi.avbpubkey": b"R" * 1032,
            "s-gsi.avbpubkey": b"S" * 1032,
        }
        rd = bcb.build_ramdisk_cpio(
            init_bin=b"\x7fELFinit",
            init_stock_bin=b"\x7fELFstock",
            config_sp4=bcb.pack_sp4(b"\x01" + bytes(4095)),
            ram_host_sp4=bcb.pack_sp4(b"\x02" + bytes(4095)),
            gsi_pubkeys=gsi,
            fstab_bytes=bcb.generate_first_stage_fstab(),
        )
        self.assertEqual(rd[:2], b"\x1f\x8b")
        entries = bcb.unpack_cpio(rd)
        names = [n for n, _, _ in entries]
        self.assertEqual(names[-1], "TRAILER!!!")
        self.assertIn("fstab.qcom", names)
        self.assertIn("aosp_ram_fstab.sp4", names)
        self.assertIn("aosp_ram_host.sp4", names)
        fstab = dict((n, d) for n, _, d in entries)["fstab.qcom"].decode("utf-8")
        self.assertIn("slotselect", fstab)
        self.assertIn("AOSP-XR", fstab)

    def test_boot_v2_extract_and_authorize_delta(self):
        carrier = bytearray(bcb.ENGINE_CAP + 8192)
        carrier[0:4] = b"ARM6"
        loader_dtb = b"\xd0\x0d\xfe\xed" + b"DTB_PAYLOAD" * 64
        review = bcb.build_boot_v2_image(bytes(carrier), loader_dtb, dtb_addr=0x01F00000)

        self.assertEqual(bcb.extract_boot_v2_kernel(review), bytes(carrier))
        got_dtb, got_addr = bcb.extract_boot_v2_dtb(review)
        self.assertEqual(got_dtb, loader_dtb)
        self.assertEqual(got_addr, 0x01F00000)

        live, changed = bcb.authorize_live_boot_image(
            review, kernel_entry_sym=0x100, psci_reset_sym=0x108
        )
        self.assertEqual(len(live), len(review))
        # Only 16 gate bytes (4096+0x100..0x110) + header digest bytes (576..608) may differ.
        non_digest = set(changed) - set(range(576, 608))
        self.assertEqual(non_digest, set(range(4096 + 0x100, 4096 + 0x110)))
        self.assertEqual(
            struct.unpack_from("<2Q", live, 4096 + 0x100),
            (bcb.AUTH_TOKEN, bcb.AUTH_TOKEN),
        )
        # Re-authorizing an already authorized image or corrupting digest MUST fail closed.
        with self.assertRaises(ValueError):
            bcb.authorize_live_boot_image(live, kernel_entry_sym=0x100, psci_reset_sym=0x108)
        broken = bytearray(review)
        broken[4096 + 0x400] ^= 1
        with self.assertRaises(ValueError):
            bcb.authorize_live_boot_image(bytes(broken), kernel_entry_sym=0x100, psci_reset_sym=0x108)

    def test_assemble_carrier_pins_hashes_and_image_size(self):
        engine = bytearray(bcb.ENGINE_CAP)
        k = b"K" * 5000
        f = b"F" * 3000
        r = b"R" * 6000
        boff = 0x9000
        carrier = bcb.assemble_carrier(bytes(engine), boff, k, f, r)
        self.assertEqual(struct.unpack_from("<Q", carrier, 16)[0], len(carrier))
        magic, ver, total = struct.unpack_from("<3Q", carrier, boff)
        self.assertEqual((magic, ver, total), (bcb.BUNDLE_MAGIC, 1, len(carrier)))
        for idx, data in enumerate((k, f, r)):
            off, sz = struct.unpack_from("<2Q", carrier, boff + 24 + idx * 48)
            digest = carrier[boff + 40 + idx * 48 : boff + 72 + idx * 48]
            self.assertEqual(sz, len(data))
            self.assertEqual(carrier[off : off + sz], data)
            self.assertEqual(digest, hashlib.sha256(data).digest())

    def test_patch_aosp_init_overlays_for_manifest_matches_real_source(self):
        src = (Path(__file__).resolve().parent / "src/aosp_stage_c_init.c").read_text(encoding="utf-8")
        present = [rel for rel, _, _ in bcb.VP_OVERLAY_MOUNTS] + ["/liblambda_ape.so"]
        patched = bcb.patch_aosp_init_overlays_for_manifest(src, present)
        self.assertIn("/dev/.aosp_fstab_mnt/no_nfc.xml", patched)
        self.assertIn("/dev/.aosp_fstab_mnt/aosp_soft_gatekeeper", patched)
        self.assertIn("/dev/.aosp_fstab_mnt/liblambda_ape.so", patched)
        self.assertNotIn("/dev/.aosp_fstab_mnt/libimu_hal_6dof.so", patched)

    def test_patch_fdt_xpu_guard_rejects_bad_magic_and_duplicate(self):
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            with self.assertRaises(ValueError):
                bcb.patch_fdt_xpu_guard(b"NOT_FDT" * 16, tdp)
            dup = bytearray(struct.pack(">2I", bcb.FDT_MAGIC, 96) + b"\x00" * 64 + b"vive_xpu_guard@a0000000\x00")
            struct.pack_into(">I", dup, 4, len(dup))
            with self.assertRaises(ValueError):
                bcb.patch_fdt_xpu_guard(bytes(dup), tdp)

    def test_split_dtbs_and_extract_dtbo_entry(self) -> None:
        dtb0 = struct.pack(">2I", bcb.FDT_MAGIC, 48) + b"\x11" * 40
        dtb1 = struct.pack(">2I", bcb.FDT_MAGIC, 52) + b"\x22" * 44
        parts = bcb.split_concatenated_dtbs(dtb0 + dtb1)
        self.assertEqual(parts, [dtb0, dtb1])

        ov0 = struct.pack(">2I", bcb.FDT_MAGIC, 44) + b"\xaa" * 36
        ov1 = struct.pack(">2I", bcb.FDT_MAGIC, 48) + b"\xbb" * 40
        ent_off = 32
        ent_sz = 32
        off0 = ent_off + 2 * ent_sz
        off1 = off0 + len(ov0)
        total = off1 + len(ov1)
        hdr = struct.pack(">8I", bcb.DTBO_TABLE_MAGIC, total, 32, ent_sz, 2, ent_off, 2048, 0)
        e0 = struct.pack(">8I", len(ov0), off0, 0, 0, 0, 0, 0, 0)
        e1 = struct.pack(">8I", len(ov1), off1, 1, 0, 0, 0, 0, 0)
        dtbo = hdr + e0 + e1 + ov0 + ov1
        self.assertEqual(bcb.extract_dtbo_entry(dtbo, 0), ov0)
        self.assertEqual(bcb.extract_dtbo_entry(dtbo, 1), ov1)
        with self.assertRaises(IndexError):
            bcb.extract_dtbo_entry(dtbo, 2)

    def test_format_avb_pubkey_header_strict_rsa4096(self) -> None:
        good = struct.pack(">I", 4096) + bytes(range(256)) * 4 + b"\x00" * 4
        self.assertEqual(len(good), 1032)
        hdr = bcb.format_avb_pubkey_header(good)
        self.assertIn("aosp_avb_trusted_pubkey[1032]", hdr)
        with self.assertRaises(ValueError):
            bcb.format_avb_pubkey_header(b"\x01\x02\x03")
        bad_bits = struct.pack(">I", 2048) + b"\x00" * 1028
        with self.assertRaises(ValueError):
            bcb.format_avb_pubkey_header(bad_bits)

    def test_normalize_adb_pubkey_strict_rsapublickey(self) -> None:
        raw_struct = struct.pack("<I", 64) + b"\x55" * 520
        b64 = base64.b64encode(raw_struct).decode("ascii")
        clean = bcb.normalize_adb_pubkey(f"{b64} user@private-host.local\n")
        self.assertEqual(clean, f"{b64} aosp-xr@local\n")
        self.assertNotIn("private-host", clean)
        with self.assertRaises(ValueError):
            bcb.normalize_adb_pubkey("short bad@host")
        with self.assertRaises(ValueError):
            bcb.normalize_adb_pubkey(f"{b64} a\n{b64} b\n")

    def test_manifest_validation_and_brand_host_scan(self) -> None:
        good_manifest = {
            "size_mib": 42,
            "inodes": 6144,
            "volume_label": "aosp_persist_cfg",
            "root": {"mode": "040755", "uid": 0, "gid": 0, "selinux": "u:object_r:system_file:s0"},
            "dirs": [{"path": "/sub", "mode": "040755", "uid": 0, "gid": 0, "selinux": "u:object_r:system_file:s0"}],
            "files": [
                {
                    "path": "/sub/a.bin",
                    "mode": "0100644",
                    "uid": 0,
                    "gid": 0,
                    "selinux": "u:object_r:system_file:s0",
                    "sha256": "0" * 64,
                    "bytes": 4,
                }
            ],
        }
        bcb.validate_config_manifest(good_manifest)
        bad_path = json.loads(json.dumps(good_manifest))
        bad_path["files"][0]["path"] = "/sub/../escape"
        with self.assertRaises(ValueError):
            bcb.validate_config_manifest(bad_path)
        bad_space = json.loads(json.dumps(good_manifest))
        bad_space["files"][0]["path"] = "/sub/a b"
        with self.assertRaises(ValueError):
            bcb.validate_config_manifest(bad_space)
        bad_mode = json.loads(json.dumps(good_manifest))
        bad_mode["files"][0]["mode"] = "040755"
        with self.assertRaises(ValueError):
            bcb.validate_config_manifest(bad_mode)
        no_hash = json.loads(json.dumps(good_manifest))
        del no_hash["files"][0]["sha256"]
        with self.assertRaises(ValueError):
            bcb.validate_config_manifest(no_hash)
        bcb.validate_config_manifest(no_hash, overrides={"/sub/a.bin": Path("override.bin")})

        bcb.assert_zero_brand_and_host_paths(b"clean binary payload", label="clean", forbidden_paths=["/home/dev"])
        with self.assertRaises(ValueError):
            bcb.assert_zero_brand_and_host_paths(b"prefix " + b"".join((b"PO", b"CA")) + b" suffix", label="brand")
        with self.assertRaises(ValueError):
            bcb.assert_zero_brand_and_host_paths(b"path=/Users/alice/foo", label="host")

    def test_boot_v2_rejects_long_cmdline_and_small_carrier_sym(self) -> None:
        with self.assertRaises(ValueError):
            bcb.build_boot_v2_image(b"A" * 4096, b"B" * 64, cmdline="x" * 512)
        img = bcb.build_boot_v2_image(b"\x00" * 4096, b"B" * 64, os_version=0x14000172)
        self.assertEqual(bcb.extract_boot_v2_os_version(img), 0x14000172)
        with self.assertRaises(ValueError):
            bcb.authorize_live_boot_image(img, kernel_entry_sym=8192, psci_reset_sym=8200)

    def test_resolve_libavb_sources_supports_a14_and_a15_layouts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d14 = Path(td) / "a14"
            d14.mkdir()
            for name in (*bcb.LIBAVB_COMMON_C_FILES, "avb_sha256.c", "avb_sha512.c"):
                (d14 / name).write_text("", encoding="utf-8")
            srcs14, inc14 = bcb.resolve_libavb_sources(d14)
            self.assertEqual(len(srcs14), len(bcb.LIBAVB_COMMON_C_FILES) + 2)
            self.assertEqual(inc14, [])

            d15 = Path(td) / "a15"
            (d15 / "sha").mkdir(parents=True)
            for name in bcb.LIBAVB_COMMON_C_FILES:
                (d15 / name).write_text("", encoding="utf-8")
            (d15 / "sha" / "sha256_impl.c").write_text("", encoding="utf-8")
            (d15 / "sha" / "sha512_impl.c").write_text("", encoding="utf-8")
            srcs15, inc15 = bcb.resolve_libavb_sources(d15)
            self.assertEqual(len(srcs15), len(bcb.LIBAVB_COMMON_C_FILES) + 2)
            self.assertEqual(inc15, [d15 / "sha"])

    def test_extract_boot_v2_ramdisk_assets_and_sign_kit_props(self) -> None:
        f_file = (1, 0o100755, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0)
        f_dir = (2, 0o040755, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0)
        f_trl = (0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0)
        rd = bcb.pack_cpio(
            [
                ("init", f_file, b"STOCK738INIT"),
                ("avb", f_dir, b""),
                ("avb/q-gsi.avbpubkey", f_file, b"Q" * 16),
                ("avb/r-gsi.avbpubkey", f_file, b"R" * 16),
                ("avb/s-gsi.avbpubkey", f_file, b"S" * 16),
                ("TRAILER!!!", f_trl, b""),
            ]
        )
        hdr = bytearray(bcb.PAGE_SIZE)
        hdr[0:8] = b"ANDROID!"
        struct.pack_into(
            "<10I",
            hdr,
            8,
            4096,
            bcb.KERNEL_ADDR,
            len(rd),
            bcb.RAMDISK_ADDR,
            0,
            0,
            bcb.TAGS_ADDR,
            bcb.PAGE_SIZE,
            bcb.HEADER_VERSION_2,
            bcb.DEFAULT_OS_VERSION,
        )
        struct.pack_into("<IQIIQ", hdr, 1632, 0, 0, bcb.BOOT_V2_HEADER_SIZE, 64, 0x01F00000)
        boot_img = bytes(hdr) + b"K" * 4096 + rd + bytes((-len(rd)) % bcb.PAGE_SIZE) + b"D" * 64
        init_b, gsi = bcb.extract_boot_v2_ramdisk_assets(boot_img)
        self.assertEqual(init_b, b"STOCK738INIT")
        self.assertEqual(gsi["q-gsi.avbpubkey"], b"Q" * 16)
        self.assertEqual(gsi["s-gsi.avbpubkey"], b"S" * 16)

        cmd = bcb.build_boot_avb_footer_cmd(
            avbtool_bin="avbtool",
            boot_img=Path("boot.img"),
            avb_key_pem=Path("k.pem"),
            startup_sha256="a" * 64,
        )
        self.assertIn("aosp.boot_delivery:slot_installed", cmd)
        self.assertIn(f"aosp.boot_startup_sha256:{'a' * 64}", cmd)
        with self.assertRaises(ValueError):
            bcb.build_boot_avb_footer_cmd(
                avbtool_bin="avbtool",
                boot_img=Path("boot.img"),
                avb_key_pem=Path("k.pem"),
                startup_sha256="not-a-sha",
            )


if __name__ == "__main__":
    unittest.main()
