#!/usr/bin/env python3
"""Standalone, zero-parent-image Stage-C slot-agnostic (_a/_b) boot.img builder.

Assembles a complete Stage-C Android boot_img v2 carrier directly from clean inputs:
  - Raw Linux 4.19.157-perf kernel extracted from reconstructed .965 boot.img
  - Coherent merged .965 FDT (optionally patched with the ABL XPU no-map guard)
  - Raw loader DTB extracted from the user's unlocked .738 boot.img
  - Fresh zero-slack config.ext4 built from a declarative config tree + manifest
  - Fresh zero-slack aosp_ram_host.ext4 (48 MiB)
  - Fresh freestanding ARM64 PID 1 (aosp_stage_c_init.c) with user adbkey.pub & startup.rc
  - Fresh slot-agnostic (_a/_b) ARM64 bare-metal relay ELF (ISA/caps audited)

Defaults to review-only (0/0 dual authorization gates); never accesses a device.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]

PAGE_SIZE = 4096
HEADER_VERSION_2 = 2
BOOT_V2_HEADER_SIZE = 1660
KERNEL_ADDR = 0x00008000
RAMDISK_ADDR = 0x01000000
TAGS_ADDR = 0x00000100
DEFAULT_OS_VERSION = 0x14000172
DEFAULT_CMDLINE = (
    "androidboot.hardware=qcom androidboot.memcg=1 lpm_levels.sleep_disabled=1 "
    "video=vfb:640x400,bpp=32,memsize=3072000 msm_rtb.filter=0x237 "
    "service_locator.enable=1 androidboot.usbcontroller=a600000.dwc3 "
    "swiotlb=2048 loop.max_part=0 cgroup.memory=nokmem,nosocket "
    "reboot=panic_warm buildvariant=user androidboot.init_rc=/system/etc/init/hw/init.rc"
)

ENGINE_CAP = 4 * 1024 * 1024
RAMDISK_CAP = 24 * 1024 * 1024
CARRIER_CAP = 64 * 1024 * 1024
BUNDLE_MAGIC = 0x31424C455241434F
BUNDLE_BYTES = 168
AUTH_TOKEN = 0x965B104B41555448
SP4_MAX_CHUNKS = 65536
SP4_MAX_TOTAL_BYTES = 256 * 1024 * 1024

FAKE_EXT4_TIME = "1700000000"
CONFIG_EXT4_UUID = "a05c0001-0965-4a05-8001-000000000001"
CONFIG_EXT4_HASH_SEED = "a05c0001-0965-4a05-8001-000000000002"
RAM_HOST_EXT4_UUID = "a05c0002-0965-4a05-8002-000000000001"
RAM_HOST_EXT4_HASH_SEED = "a05c0002-0965-4a05-8002-000000000002"

XPU_GUARD_NODE = "/reserved-memory/vive_xpu_guard@a0000000"
XPU_GUARD_REG = ("0x0", "0xa0000000", "0x0", "0x03600000")
XPU_GUARD_START = 0xA0000000
XPU_GUARD_END = 0xA3600000
DTBO_TABLE_MAGIC = 0xD7B7AB1E
FDT_MAGIC = 0xD00DFEED
AVB_RSA4096_PUBKEY_BYTES = 1032

MANIFEST_PATH_RE = re.compile(r"^/[A-Za-z0-9._@+-]+(/[A-Za-z0-9._@+-]+)*$")
SELINUX_CTX_RE = re.compile(r"^u:object_r:[a-z0-9_]+:s0$")
BRAND_BYTES_RE = re.compile(
    rb"(" + b"".join((b"project", b"po", b"ca")) + rb"|" + b"".join((b"po", b"ca")) + rb")",
    re.IGNORECASE,
)
LIBAVB_COMMON_C_FILES: Sequence[str] = (
    "avb_crypto.c",
    "avb_descriptor.c",
    "avb_footer.c",
    "avb_hash_descriptor.c",
    "avb_property_descriptor.c",
    "avb_rsa.c",
    "avb_util.c",
    "avb_vbmeta_image.c",
)


def resolve_libavb_sources(libavb_dir: Path) -> Tuple[List[Path], List[Path]]:
    """Resolve libavb C sources and extra include dirs across Android 14 and AOSP 15 layouts."""
    srcs = [libavb_dir / name for name in LIBAVB_COMMON_C_FILES]
    inc_dirs: List[Path] = []
    legacy_sha = (libavb_dir / "avb_sha256.c", libavb_dir / "avb_sha512.c")
    modern_sha = (libavb_dir / "sha" / "sha256_impl.c", libavb_dir / "sha" / "sha512_impl.c")
    if all(p.is_file() for p in legacy_sha):
        srcs.extend(legacy_sha)
    elif all(p.is_file() for p in modern_sha):
        srcs.extend(modern_sha)
        inc_dirs.append(libavb_dir / "sha")
    else:
        raise FileNotFoundError(
            f"Missing libavb SHA sources in {libavb_dir} (expected avb_sha256.c or sha/sha256_impl.c)"
        )
    for p in srcs:
        if not p.is_file():
            raise FileNotFoundError(f"Missing libavb source: {p}")
    return srcs, inc_dirs

# Declarative RO bind-mount overlays injected into aosp_stage_c_init.c whenever the
# corresponding file/directory exists in the declarative config.ext4 manifest.
VP_OVERLAY_MOUNTS: Tuple[Tuple[str, str, str], ...] = (
    ("/no_nfc.xml", "/vendor/etc/permissions/android.hardware.nfc.xml", "aosp: NFC feature overlay failed"),
    ("/product_build.prop", "/product/etc/build.prop", "aosp: product_build.prop overlay failed"),
    ("/libopenxr_android.so", "/system/lib64/libopenxr_android.so", "aosp: libopenxr_android.so overlay failed"),
    ("/public.libraries.txt", "/system/etc/public.libraries.txt", "aosp: public.libraries.txt overlay failed"),
    ("/init.qcom.post_boot.sh", "/vendor/bin/init.qcom.post_boot.sh", "aosp: init.qcom.post_boot.sh overlay failed"),
    (
        "/android.hardware.health@2.0-impl-2.1-qti.so",
        "/vendor/lib64/hw/android.hardware.health@2.0-impl-2.1-qti.so",
        "vive: health HAL overlay failed",
    ),
    (
        "/libhtc_scene_planes_client.so",
        "/system/lib64/libgg_emu_scene_planes_client.so",
        "vive: htc_scene_planes overlay failed",
    ),
    (
        "/libhtc_map_annotations_client.so",
        "/system/lib64/libgg_emu_map_annotations_client.so",
        "vive: htc_map_annotations overlay failed",
    ),
    (
        "/libhtc_spaces_client.so",
        "/system/lib64/libgg_emu_spaces_client.so",
        "vive: htc_spaces overlay failed",
    ),
    (
        "/vive_boundary_privapp",
        "/system/system_ext/priv-app/SdkSetup",
        "vive: boundary_settings priv-app bind failed",
    ),
    (
        "/privapp-permissions-vive-boundary.xml",
        "/system/system_ext/etc/permissions/com.android.sdksetup.xml",
        "vive: boundary_settings perms bind failed",
    ),
    (
        "/vive_audio_policy_configuration.xml",
        "/vendor/etc/audio_policy_configuration.xml",
        "vive: audio_policy_configuration.xml bind failed",
    ),
    (
        "/vive_mixer_paths_vive.xml",
        "/vendor/etc/mixer_paths_vive.xml",
        "vive: mixer_paths_vive.xml bind failed",
    ),
    (
        "/vendor_vintf_manifest.xml",
        "/vendor/etc/vintf/manifest.xml",
        "vive: vendor_vintf_manifest.xml bind failed",
    ),
    (
        "/vive_thermal_hal",
        "/vendor/bin/hw/android.hardware.thermal@2.0-service.qti",
        "vive: vive_thermal_hal bind failed",
    ),
    (
        "/task_profiles.json",
        "/system/etc/task_profiles.json",
        "aosp: task_profiles.json bind failed",
    ),
    (
        "/aosp_soft_gatekeeper",
        "/vendor/bin/hw/android.hardware.gatekeeper@1.0-service-qti",
        "aosp: aosp_soft_gatekeeper bind failed",
    ),
)

CHI_OVERLAY_MOUNTS: Tuple[Tuple[str, str, str], ...] = (
    ("/liblambda_ape.so", "/vendor/lib64/liblambda_ape.so", "vive: FAIL bind liblambda_ape.so"),
    ("/libimu_hal_6dof.so", "/vendor/lib64/libimu_hal_6dof.so", "vive: FAIL bind libimu_hal_6dof.so"),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def c_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def assert_zero_brand_and_host_paths(
    blob: bytes,
    *,
    label: str,
    forbidden_paths: Sequence[str] = (),
) -> None:
    """Fail closed if a build artifact contains forbidden brand tokens or host paths."""
    m = BRAND_BYTES_RE.search(blob)
    if m:
        raise ValueError(f"{label} contains forbidden brand token at offset 0x{m.start():x}")
    needles = [b"/Users/", *(p.encode("utf-8") for p in forbidden_paths if p and len(p) >= 4)]
    for needle in needles:
        idx = blob.find(needle)
        if idx >= 0:
            raise ValueError(f"{label} leaks host path {needle.decode('utf-8', 'replace')!r} at offset 0x{idx:x}")


def _ext4_deterministic_env() -> Dict[str, str]:
    env = os.environ.copy()
    env["E2FSPROGS_FAKE_TIME"] = FAKE_EXT4_TIME
    env["TZ"] = "UTC"
    return env


def _git_provenance(repo_root: Path) -> Tuple[str, bool]:
    try:
        commit = subprocess.check_output(["git", "-C", str(repo_root), "rev-parse", "HEAD"], text=True).strip()
        dirty = bool(subprocess.check_output(["git", "-C", str(repo_root), "status", "--porcelain"], text=True).strip())
        return commit, dirty
    except Exception:
        return "unknown", True


def pack_sp4(raw_bytes: bytes, chunk_size: int = 4096) -> bytes:
    """Pack a raw filesystem image into the compact P4SP non-zero chunk format."""
    if chunk_size <= 0 or (chunk_size & (chunk_size - 1)) != 0:
        raise ValueError(f"Invalid SP4 chunk_size: {chunk_size}")
    if len(raw_bytes) == 0 or len(raw_bytes) > SP4_MAX_TOTAL_BYTES:
        raise ValueError(f"Unsupported P4SP payload size: {len(raw_bytes)}")
    chunks = [
        (off, raw_bytes[off : off + chunk_size])
        for off in range(0, len(raw_bytes), chunk_size)
        if any(raw_bytes[off : off + chunk_size])
    ]
    if len(chunks) > SP4_MAX_CHUNKS:
        raise ValueError(f"P4SP chunk count {len(chunks)} exceeds limit {SP4_MAX_CHUNKS}")
    packed = (
        b"P4SP"
        + struct.pack("<QII", len(raw_bytes), len(chunks), 0)
        + b"".join(struct.pack("<QI", off, len(chunk)) + chunk for off, chunk in chunks)
    )
    if unpack_sp4(packed) != raw_bytes:
        raise RuntimeError("P4SP pack/unpack round-trip verification failed")
    return packed


def unpack_sp4(sp_bytes: bytes) -> bytes:
    """Unpack and strictly validate a P4SP sparse chunk stream."""
    if len(sp_bytes) < 20 or sp_bytes[:4] != b"P4SP":
        raise ValueError("Invalid P4SP header magic")
    total, count, reserved = struct.unpack_from("<QII", sp_bytes, 4)
    if reserved != 0 or total == 0 or total > 256 * 1024 * 1024:
        raise ValueError(f"Invalid P4SP metadata: total={total} reserved={reserved}")
    out = bytearray(total)
    cursor = 20
    prior_end = 0
    for _ in range(count):
        if cursor + 12 > len(sp_bytes):
            raise ValueError("Truncated P4SP chunk header")
        dest, size = struct.unpack_from("<QI", sp_bytes, cursor)
        cursor += 12
        if dest < prior_end or dest + size > total or cursor + size > len(sp_bytes):
            raise ValueError(f"Invalid P4SP extent: dest={dest} size={size}")
        out[dest : dest + size] = sp_bytes[cursor : cursor + size]
        cursor += size
        prior_end = dest + size
    if cursor != len(sp_bytes):
        raise ValueError(f"Unexpected trailing P4SP bytes: {len(sp_bytes) - cursor}")
    return bytes(out)


def pack_cpio(entries: Sequence[Tuple[str, Sequence[int], bytes]]) -> bytes:
    """Pack deterministic gzipped newc (070701) CPIO archive (mtime=0, 512-byte padded)."""
    out = bytearray()
    for name, fields, data in entries:
        if len(fields) != 13:
            raise ValueError(f"Expected 13 CPIO fields for {name!r}, got {len(fields)}")
        f = list(fields)
        f[6] = len(data)
        name_b = name.encode("utf-8") + b"\x00"
        f[11] = len(name_b)
        out += b"070701" + b"".join(f"{val:08x}".encode("ascii") for val in f) + name_b
        out += bytes((-len(out)) % 4)
        out += data
        out += bytes((-len(out)) % 4)
    out += bytes((-len(out)) % 512)
    return gzip.compress(bytes(out), mtime=0)


def unpack_cpio(blob: bytes) -> List[Tuple[str, List[int], bytes]]:
    """Unpack and strictly validate a gzipped (or raw) newc (070701) CPIO archive."""
    if blob[:2] == b"\x1f\x8b":
        blob = gzip.decompress(blob)
    at = 0
    entries: List[Tuple[str, List[int], bytes]] = []
    saw_trailer = False
    while at < len(blob):
        if at + 110 > len(blob) or blob[at : at + 6] != b"070701":
            raise ValueError(f"Invalid CPIO header at offset {at}")
        fields = [int(blob[at + 6 + i * 8 : at + 14 + i * 8], 16) for i in range(13)]
        size = fields[6]
        nlen = fields[11]
        if nlen == 0 or at + 110 + nlen > len(blob):
            raise ValueError(f"Invalid CPIO name length {nlen} at offset {at}")
        raw_name = blob[at + 110 : at + 110 + nlen]
        if not raw_name.endswith(b"\x00"):
            raise ValueError(f"Unterminated CPIO name at offset {at}")
        name = raw_name[:-1].decode("utf-8")
        at = align_up(at + 110 + nlen, 4)
        if at + size > len(blob):
            raise ValueError(f"Truncated CPIO payload for {name!r}")
        data = blob[at : at + size]
        at = align_up(at + size, 4)
        entries.append((name, fields, data))
        if name == "TRAILER!!!":
            saw_trailer = True
            break
    if not saw_trailer:
        raise ValueError("Missing CPIO TRAILER!!!")
    return entries


def generate_first_stage_fstab() -> bytes:
    """Return clean slot-agnostic first-stage fstab (RO logical partitions only)."""
    return (
        "# AOSP-XR Stage-C First-Stage Fstab (slot-agnostic RO logical partitions only)\n"
        "system                                                  /system                ext4    ro,barrier=1,discard                                 wait,slotselect,avb=vbmeta_system,logical,first_stage_mount,avb_keys=/avb/q-gsi.avbpubkey:/avb/r-gsi.avbpubkey:/avb/s-gsi.avbpubkey\n"
        "product                                                 /product               ext4    ro,barrier=1,discard                                 wait,slotselect,avb=vbmeta_system,logical,first_stage_mount\n"
        "vendor                                                  /vendor                ext4    ro,barrier=1,discard                                 wait,slotselect,avb,logical,first_stage_mount\n"
        "odm                                                     /odm                   ext4    ro,barrier=1,discard                                 wait,slotselect,avb,logical,first_stage_mount\n"
    ).encode("utf-8")


def _parse_boot_v2_header(boot_bytes: bytes) -> Dict[str, int]:
    if len(boot_bytes) < PAGE_SIZE or boot_bytes[:8] != b"ANDROID!":
        raise ValueError("Invalid Android boot image magic")
    ksz, kaddr, rsz, raddr, ssz, saddr, taddr, psize, hver, osver = struct.unpack_from("<10I", boot_bytes, 8)
    if hver != HEADER_VERSION_2 or psize != PAGE_SIZE:
        raise ValueError(f"Unsupported boot_img header version={hver} page_size={psize}")
    rec_dtbo_sz, rec_dtbo_off, hdr_sz, dtb_sz, dtb_addr = struct.unpack_from("<IQIIQ", boot_bytes, 1632)
    if hdr_sz < BOOT_V2_HEADER_SIZE:
        raise ValueError(f"Unexpected boot_img v2 header size: {hdr_sz}")
    return {
        "kernel_size": ksz,
        "kernel_addr": kaddr,
        "ramdisk_size": rsz,
        "ramdisk_addr": raddr,
        "second_size": ssz,
        "second_addr": saddr,
        "tags_addr": taddr,
        "page_size": psize,
        "header_version": hver,
        "os_version": osver,
        "rec_dtbo_size": rec_dtbo_sz,
        "rec_dtbo_offset": rec_dtbo_off,
        "header_size": hdr_sz,
        "dtb_size": dtb_sz,
        "dtb_addr": dtb_addr,
    }


def extract_boot_v2_kernel(boot_bytes: bytes) -> bytes:
    """Extract raw kernel payload from an Android boot_img v2 image."""
    h = _parse_boot_v2_header(boot_bytes)
    ksz = h["kernel_size"]
    if ksz == 0 or PAGE_SIZE + ksz > len(boot_bytes):
        raise ValueError(f"Invalid kernel size {ksz} in boot_img v2")
    return boot_bytes[PAGE_SIZE : PAGE_SIZE + ksz]


def extract_boot_v2_dtb(boot_bytes: bytes) -> Tuple[bytes, int]:
    """Extract raw loader DTB payload and load address from an Android boot_img v2 image."""
    h = _parse_boot_v2_header(boot_bytes)
    ps = h["page_size"]
    off = (
        ps
        + align_up(h["kernel_size"], ps)
        + align_up(h["ramdisk_size"], ps)
        + align_up(h["second_size"], ps)
        + align_up(h["rec_dtbo_size"], ps)
    )
    dtb_sz = h["dtb_size"]
    if dtb_sz == 0 or off + dtb_sz > len(boot_bytes):
        raise ValueError(f"Invalid DTB span off={off} size={dtb_sz} in boot_img v2")
    return boot_bytes[off : off + dtb_sz], h["dtb_addr"]


def extract_boot_v2_os_version(boot_bytes: bytes) -> int:
    """Extract os_version (Android version + security patch level) from a boot_img v2 header."""
    return _parse_boot_v2_header(boot_bytes)["os_version"]


def extract_boot_v2_ramdisk_assets(boot_bytes: bytes) -> Tuple[bytes, Dict[str, bytes]]:
    """Extract stock first-stage /init and {q,r,s}-gsi.avbpubkey directly from a boot_img v2 ramdisk."""
    h = _parse_boot_v2_header(boot_bytes)
    ps = h["page_size"]
    rsz = h["ramdisk_size"]
    roff = ps + align_up(h["kernel_size"], ps)
    if rsz == 0 or roff + rsz > len(boot_bytes):
        raise ValueError(f"Invalid ramdisk span off={roff} size={rsz} in boot_img v2")
    entries = {name.lstrip("./"): data for name, _fields, data in unpack_cpio(boot_bytes[roff : roff + rsz])}
    if "init" not in entries or not entries["init"]:
        raise ValueError("Missing /init in stock boot_img v2 ramdisk")
    gsi: Dict[str, bytes] = {}
    for name in ("q-gsi.avbpubkey", "r-gsi.avbpubkey", "s-gsi.avbpubkey"):
        key = f"avb/{name}"
        if key not in entries or not entries[key]:
            raise ValueError(f"Missing /{key} in stock boot_img v2 ramdisk")
        gsi[name] = entries[key]
    return entries["init"], gsi


def build_boot_v2_image(
    carrier: bytes,
    loader_dtb: bytes,
    *,
    dtb_addr: int = 0x01F00000,
    cmdline: str = DEFAULT_CMDLINE,
    os_version: int = DEFAULT_OS_VERSION,
) -> bytes:
    """Wrap carrier + loader DTB into an Android boot_img v2 container (id = SHA-256(carrier+dtb))."""
    if not carrier or len(carrier) > CARRIER_CAP:
        raise ValueError(f"Invalid carrier length: {len(carrier)}")
    if not loader_dtb:
        raise ValueError("Empty loader DTB")
    cmd_b = cmdline.encode("ascii")
    if len(cmd_b) >= 512:
        raise ValueError(f"Cmdline too long for boot_img v2 primary field: {len(cmd_b)}")

    hdr = bytearray(PAGE_SIZE)
    hdr[0:8] = b"ANDROID!"
    struct.pack_into(
        "<10I",
        hdr,
        8,
        len(carrier),
        KERNEL_ADDR,
        0,
        RAMDISK_ADDR,
        0,
        0,
        TAGS_ADDR,
        PAGE_SIZE,
        HEADER_VERSION_2,
        os_version,
    )
    hdr[64 : 64 + len(cmd_b)] = cmd_b
    # boot_img v2 id[8] (SHA-256 of carrier + loader_dtb)
    hdr[576:608] = hashlib.sha256(carrier + loader_dtb).digest()
    struct.pack_into("<IQIIQ", hdr, 1632, 0, 0, BOOT_V2_HEADER_SIZE, len(loader_dtb), dtb_addr)

    carrier_padded = carrier + bytes((-len(carrier)) % PAGE_SIZE)
    dtb_padded = loader_dtb + bytes((-len(loader_dtb)) % PAGE_SIZE)
    return bytes(hdr) + carrier_padded + dtb_padded


def authorize_live_boot_image(
    review_img: bytes,
    *,
    kernel_entry_sym: int,
    psci_reset_sym: int,
) -> Tuple[bytes, List[int]]:
    """Flip the dual 64-bit relay authorization gates in a review-only boot image."""
    h = _parse_boot_v2_header(review_img)
    if h["ramdisk_size"] != 0 or h["second_size"] != 0 or h["rec_dtbo_size"] != 0:
        raise ValueError("Expected carrier-only boot_img v2 with zero ramdisk/second/rec_dtbo")
    ksz = h["kernel_size"]
    dtb_sz = h["dtb_size"]
    dtb_off = PAGE_SIZE + align_up(ksz, PAGE_SIZE)
    if ksz == 0 or dtb_off + dtb_sz > len(review_img):
        raise ValueError("Truncated review boot image")
    carrier = bytearray(review_img[PAGE_SIZE : PAGE_SIZE + ksz])
    loader_dtb = review_img[dtb_off : dtb_off + dtb_sz]
    if hashlib.sha256(bytes(carrier) + loader_dtb).digest() != review_img[576:608]:
        raise ValueError("Review boot image header digest mismatch")

    if kernel_entry_sym == psci_reset_sym:
        raise ValueError("Authorization gate symbol alias rejected")
    gate_offsets: List[int] = []
    for sym in (kernel_entry_sym, psci_reset_sym):
        if sym < 0 or sym + 8 > min(ENGINE_CAP, ksz) or sym % 8 != 0:
            raise ValueError(f"Authorization gate symbol out of carrier bounds: 0x{sym:x}")
        cur_val = struct.unpack_from("<Q", carrier, sym)[0]
        if cur_val != 0:
            raise ValueError(f"Review gate at 0x{sym:x} is not 0 (got 0x{cur_val:x})")
        struct.pack_into("<Q", carrier, sym, AUTH_TOKEN)
        gate_offsets.extend(range(PAGE_SIZE + sym, PAGE_SIZE + sym + 8))

    out = bytearray(review_img)
    out[PAGE_SIZE : PAGE_SIZE + ksz] = carrier
    new_digest = hashlib.sha256(bytes(carrier) + loader_dtb).digest()
    out[576:608] = new_digest
    changed = sorted(
        {i for i in range(576, 608) if out[i] != review_img[i]}
        | {i for i in gate_offsets if out[i] != review_img[i]}
    )
    return bytes(out), changed


def split_concatenated_dtbs(dtb_section: bytes) -> List[bytes]:
    """Split a concatenated boot_img v2 DTB section into individual FDT blobs."""
    dtbs: List[bytes] = []
    pos = 0
    while pos + 8 <= len(dtb_section):
        magic, size = struct.unpack_from(">2I", dtb_section, pos)
        if magic != FDT_MAGIC:
            break
        if size < 40 or pos + size > len(dtb_section):
            raise ValueError(f"Truncated FDT at offset {pos}: size={size}, avail={len(dtb_section) - pos}")
        dtbs.append(dtb_section[pos : pos + size])
        pos += size
    if not dtbs:
        raise ValueError("No valid FDT blobs found in DTB section")
    return dtbs


def extract_dtbo_entry(dtbo_bytes: bytes, index: int) -> bytes:
    """Extract a single DTBO overlay blob by index from an Android dtbo_table image."""
    if len(dtbo_bytes) < 32:
        raise ValueError("DTBO image too small")
    magic, _total_sz, _hdr_sz, ent_sz, ent_cnt, ent_off, _page_sz, _ver = struct.unpack_from(">8I", dtbo_bytes, 0)
    if magic != DTBO_TABLE_MAGIC:
        raise ValueError(f"Invalid DTBO magic: 0x{magic:08x}")
    if index < 0 or index >= ent_cnt:
        raise IndexError(f"DTBO index {index} out of range (entries={ent_cnt})")
    if ent_sz < 8 or ent_off + (index + 1) * ent_sz > len(dtbo_bytes):
        raise ValueError("DTBO table entry out of bounds")
    size, offset = struct.unpack_from(">2I", dtbo_bytes, ent_off + index * ent_sz)
    if size < 40 or offset + size > len(dtbo_bytes):
        raise ValueError(f"DTBO entry {index} payload out of bounds")
    blob = dtbo_bytes[offset : offset + size]
    if struct.unpack_from(">I", blob, 0)[0] != FDT_MAGIC:
        raise ValueError(f"DTBO entry {index} lacks FDT magic")
    return blob


def merge_fdt_from_965_images(
    boot_965_bytes: bytes,
    dtbo_965_bytes: bytes,
    work_dir: Path,
    *,
    base_index: int = 0,
    overlay_index: int = 5,
) -> bytes:
    """Merge a coherent .965 FDT directly from boot-965 base DTB + dtbo-965 overlay via fdtoverlay."""
    dtb_sec, _ = extract_boot_v2_dtb(boot_965_bytes)
    dtbs = split_concatenated_dtbs(dtb_sec)
    if base_index < 0 or base_index >= len(dtbs):
        raise IndexError(f"Base DTB index {base_index} out of range (count={len(dtbs)})")
    overlay = extract_dtbo_entry(dtbo_965_bytes, overlay_index)
    base_p = work_dir / f"base_{base_index}.dtb"
    ov_p = work_dir / f"overlay_{overlay_index}.dtbo"
    merged_p = work_dir / f"merged_base{base_index}_ov{overlay_index}.dtb"
    base_p.write_bytes(dtbs[base_index])
    ov_p.write_bytes(overlay)
    subprocess.run(["fdtoverlay", "-i", str(base_p), "-o", str(merged_p), str(ov_p)], check=True)
    merged = merged_p.read_bytes()
    if len(merged) < 64 or struct.unpack_from(">I", merged, 0)[0] != FDT_MAGIC:
        raise ValueError("Merged FDT invalid after fdtoverlay")
    return merged


def validate_fdt_blob(fdt_bytes: bytes, *, label: str = "FDT") -> None:
    if len(fdt_bytes) < 64:
        raise ValueError(f"{label} too small ({len(fdt_bytes)} bytes)")
    magic, totalsize = struct.unpack_from(">2I", fdt_bytes, 0)
    if magic != FDT_MAGIC:
        raise ValueError(f"Invalid {label} magic: 0x{magic:08x}")
    if totalsize != len(fdt_bytes):
        raise ValueError(f"{label} totalsize mismatch: header={totalsize} actual={len(fdt_bytes)}")


def format_avb_pubkey_header(pubkey_bytes: bytes) -> str:
    """Render aosp_avb_pubkey.h pinning the user's RSA-4096 AVB public key (1032 bytes)."""
    if len(pubkey_bytes) != AVB_RSA4096_PUBKEY_BYTES:
        raise ValueError(f"Expected {AVB_RSA4096_PUBKEY_BYTES}-byte RSA-4096 AVB pubkey, got {len(pubkey_bytes)}")
    key_num_bits = struct.unpack_from(">I", pubkey_bytes, 0)[0]
    if key_num_bits != 4096:
        raise ValueError(f"Expected 4096-bit AVB pubkey header, got key_num_bits={key_num_bits}")
    rows = []
    for off in range(0, len(pubkey_bytes), 16):
        chunk = pubkey_bytes[off : off + 16]
        rows.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
    return (
        "#ifndef AOSP_AVB_PUBKEY_H\n"
        "#define AOSP_AVB_PUBKEY_H\n"
        "#include <stdint.h>\n"
        f"static const uint8_t aosp_avb_trusted_pubkey[{len(pubkey_bytes)}] = {{\n"
        + "\n".join(rows)
        + "\n};\n"
        "#endif\n"
    )


def compile_vive_optics_init(
    *,
    avb_pubkey_bytes: bytes,
    libavb_dir: Path,
    clang_bin: Path,
    sysroot: Path,
    work_dir: Path,
    crt_dir: Optional[Path] = None,
) -> bytes:
    """Compile zero-brand ARM64 vive_optics_init pinning the user's AVB public key."""
    gen_dir = work_dir / "optics_gen"
    gen_dir.mkdir(parents=True, exist_ok=True)
    (gen_dir / "aosp_avb_pubkey.h").write_text(format_avb_pubkey_header(avb_pubkey_bytes), encoding="utf-8")

    src_dir = SCRIPT_DIR / "src"
    avb_src_paths, extra_inc_dirs = resolve_libavb_sources(libavb_dir)
    avb_srcs = [str(p) for p in avb_src_paths]

    out_bin = work_dir / "vive_optics_init"
    cmd = [
        str(clang_bin),
        "--target=aarch64-linux-android29",
        f"--sysroot={sysroot}",
        "-fuse-ld=lld",
        "-Os",
        "-s",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wno-unused-parameter",
        "-DAVB_COMPILATION",
        f"-ffile-prefix-map={libavb_dir.resolve()}=libavb",
        f"-ffile-prefix-map={src_dir.resolve()}=aosp_src",
        f"-ffile-prefix-map={gen_dir.resolve()}=gen",
        f"-ffile-prefix-map={sysroot.resolve()}=sysroot",
        "-Wl,--build-id=none",
        "-Wl,-z,max-page-size=4096",
        "-I",
        str(gen_dir),
        "-I",
        str(src_dir),
        "-I",
        str(libavb_dir),
        *(arg for d in extra_inc_dirs for arg in ("-I", str(d))),
    ]
    if crt_dir is not None:
        crt_begin = crt_dir / "crtbegin_dynamic.o"
        crt_end = crt_dir / "crtend_android.o"
        if not crt_begin.is_file() or not crt_end.is_file():
            raise FileNotFoundError(f"Missing CRT objects in {crt_dir}")
        api_lib = sysroot / "usr/lib/aarch64-linux-android/29"
        cmd.extend(["-nostartfiles", str(crt_begin)])
        if api_lib.is_dir():
            cmd.append(f"-L{api_lib}")
    cmd.extend(
        [
            str(src_dir / "vive_optics_init.c"),
            str(src_dir / "aosp_boot_success_gate.c"),
            str(src_dir / "aosp_avb_sysdeps.c"),
            *avb_srcs,
            "-lc",
            "-ldl",
        ]
    )
    if crt_dir is not None:
        cmd.append(str(crt_dir / "crtend_android.o"))
    cmd.extend(["-o", str(out_bin)])
    subprocess.run(cmd, check=True)
    blob = out_bin.read_bytes()
    if avb_pubkey_bytes not in blob:
        raise ValueError("Compiled vive_optics_init missing pinned AVB public key")
    return blob


def _check_reserved_memory_no_xpu_overlap(dtb_path: Path) -> None:
    """Validate /reserved-memory #address-cells/#size-cells == 2 and zero overlap with 0xA0000000..0xA3600000."""
    dts = subprocess.check_output(["dtc", "-I", "dtb", "-O", "dts", "-q", str(dtb_path)], text=True)
    m_rm = re.search(r"reserved-memory\s*\{(.*?)\n\t\};", dts, re.DOTALL)
    if not m_rm:
        raise ValueError("FDT missing /reserved-memory node")
    rm_body = m_rm.group(1)
    if "#address-cells = <0x02>;" not in rm_body and "#address-cells = <0x2>;" not in rm_body:
        raise ValueError("/reserved-memory #address-cells is not 2")
    if "#size-cells = <0x02>;" not in rm_body and "#size-cells = <0x2>;" not in rm_body:
        raise ValueError("/reserved-memory #size-cells is not 2")
    for reg_m in re.finditer(r"reg\s*=\s*<([^>]+)>;", rm_body):
        vals = [int(tok, 0) for tok in reg_m.group(1).split()]
        if len(vals) % 4 != 0:
            continue
        for i in range(0, len(vals), 4):
            base = (vals[i] << 32) | vals[i + 1]
            size = (vals[i + 2] << 32) | vals[i + 3]
            end = base + size
            if size > 0 and base < XPU_GUARD_END and end > XPU_GUARD_START:
                raise ValueError(
                    f"Existing /reserved-memory region 0x{base:x}..0x{end:x} overlaps XPU guard 0x{XPU_GUARD_START:x}..0x{XPU_GUARD_END:x}"
                )


def patch_fdt_xpu_guard(fdt_bytes: bytes, work_dir: Path) -> bytes:
    """Add the ABL XPU no-map reserved-memory guard node (0xA0000000..0xA3600000) via fdtput."""
    validate_fdt_blob(fdt_bytes, label="FDT")
    if b"vive_xpu_guard@a0000000" in fdt_bytes:
        raise ValueError("XPU guard node already present in FDT")
    work = work_dir / "native_965_xpu_guard.dtb"
    work.write_bytes(fdt_bytes)
    _check_reserved_memory_no_xpu_overlap(work)
    subprocess.run(["fdtput", "-p", "-c", str(work), XPU_GUARD_NODE], check=True)
    subprocess.run(["fdtput", "-t", "x", str(work), XPU_GUARD_NODE, "reg", *XPU_GUARD_REG], check=True)
    subprocess.run(["fdtput", str(work), XPU_GUARD_NODE, "no-map"], check=True)
    patched = work.read_bytes()
    validate_fdt_blob(patched, label="Guarded FDT")
    if b"vive_xpu_guard@a0000000" not in patched:
        raise ValueError("XPU guard node missing after fdtput")
    subprocess.run(["dtc", "-I", "dtb", "-O", "dts", "-q", "-o", "/dev/null", str(work)], check=True)
    max_slot = align_up(len(fdt_bytes), PAGE_SIZE)
    if len(patched) > max_slot:
        raise ValueError(f"Guarded FDT {len(patched)} exceeds padded slot {max_slot}")
    return patched


def _bind_ro_c(src: str, dst: str, err_tag: str) -> str:
    return (
        f'    if (sys5(__NR_mount,(long)"{src}",\n'
        f'             (long)"{dst}",0,MS_BIND,0)!=0 ||\n'
        f'        sys5(__NR_mount,0,(long)"{dst}",0,\n'
        f'             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)\n'
        f'        fail_closed_at_deadline("<3>{err_tag}\\n", AOSP_OVERRUN_SENTINEL_SEC);\n'
    )


def patch_aosp_init_overlays_for_manifest(source: str, present_paths: Sequence[str]) -> str:
    """Inject Stage-C RO bind-mount overlays into aosp_stage_c_init.c based on config manifest."""
    present = set(present_paths)
    out = source

    vp_anchor = '    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/vendor_property_contexts",'
    if out.count(vp_anchor) != 1:
        raise ValueError("Missing vendor_property_contexts anchor in aosp_stage_c_init.c")
    vp_mounts = [
        _bind_ro_c(f"/dev/.aosp_fstab_mnt{rel}", dst, tag)
        for rel, dst, tag in VP_OVERLAY_MOUNTS
        if rel in present
    ]
    if vp_mounts:
        out = out.replace(vp_anchor, "".join(vp_mounts) + vp_anchor, 1)

    chi_anchor = '    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/com.qti.chi.override.so",'
    if out.count(chi_anchor) != 1:
        raise ValueError("Missing com.qti.chi.override.so anchor in aosp_stage_c_init.c")
    chi_mounts = [
        _bind_ro_c(f"/dev/.aosp_fstab_mnt{rel}", dst, tag)
        for rel, dst, tag in CHI_OVERLAY_MOUNTS
        if rel in present
    ]
    if chi_mounts:
        out = out.replace(chi_anchor, "".join(chi_mounts) + chi_anchor, 1)

    return out


def _parse_debugfs_stat(fs: Path, path: str) -> Tuple[str, int, int, str]:
    st = subprocess.check_output(["debugfs", "-R", f"stat {path}", str(fs)], text=True, stderr=subprocess.DEVNULL)
    mode_m = re.search(r"Mode:\s+([0-7]+)", st)
    ug_m = re.search(r"User:\s+(\d+)\s+Group:\s+(\d+)", st)
    typ_m = re.search(r"Type:\s+(\w+)", st)
    if not (mode_m and ug_m and typ_m):
        raise ValueError(f"Could not parse debugfs stat for {path}")
    raw_mode = int(mode_m.group(1), 8)
    is_dir = typ_m.group(1) == "directory"
    full_mode = f"0{(0o040000 if is_dir else 0o100000) | (raw_mode & 0o7777):o}"
    ea = subprocess.check_output(
        ["debugfs", "-R", f"ea_get {path} security.selinux", str(fs)],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    ctx_m = re.search(r'"([^"]+)"', ea)
    if not ctx_m:
        raise ValueError(f"Missing security.selinux xattr on {path}")
    ctx = ctx_m.group(1).replace("\\000", "").rstrip("\x00")
    return full_mode, int(ug_m.group(1)), int(ug_m.group(2)), ctx


def _walk_debugfs(fs: Path, directory: str, dirs_out: List[str], files_out: List[str]) -> None:
    out = subprocess.check_output(["debugfs", "-R", f"ls -p {directory}", str(fs)], text=True, stderr=subprocess.DEVNULL)
    for line in out.splitlines():
        if not line.startswith("/"):
            continue
        parts = line.split("/")
        if len(parts) < 7:
            continue
        name = parts[5]
        mode_oct = int(parts[2], 8)
        if name in (".", "..", "", "lost+found"):
            continue
        child = f"/{name}" if directory == "/" else f"{directory}/{name}"
        ftype = mode_oct & 0o170000
        if ftype == 0o040000:
            dirs_out.append(child)
            _walk_debugfs(fs, child, dirs_out, files_out)
        elif ftype == 0o100000:
            files_out.append(child)
        else:
            raise ValueError(f"Unsupported non-regular/non-dir entry: {child} (mode=0{mode_oct:o})")


def export_config_tree(ext4_path: Path, out_dir: Path) -> Dict[str, object]:
    """Export an ext4 config image into a declarative directory tree + config_manifest.json."""
    if out_dir.exists():
        raise FileExistsError(f"Refusing to overwrite existing export dir: {out_dir}")
    tree_dir = out_dir / "tree"
    tree_dir.mkdir(parents=True)

    dirs: List[str] = []
    files: List[str] = []
    _walk_debugfs(ext4_path, "/", dirs, files)
    dirs.sort()
    files.sort()

    r_mode, r_uid, r_gid, r_ctx = _parse_debugfs_stat(ext4_path, "/")
    manifest: Dict[str, object] = {
        "schema_version": 1,
        "volume_label": "aosp_persist_cfg",
        "size_mib": 42,
        "inodes": 6144,
        "root": {"mode": r_mode, "uid": r_uid, "gid": r_gid, "selinux": r_ctx},
        "dirs": [],
        "files": [],
    }
    for d in dirs:
        mode, uid, gid, ctx = _parse_debugfs_stat(ext4_path, d)
        (tree_dir / d.lstrip("/")).mkdir(parents=True, exist_ok=True)
        manifest["dirs"].append({"path": d, "mode": mode, "uid": uid, "gid": gid, "selinux": ctx})

    for f in files:
        mode, uid, gid, ctx = _parse_debugfs_stat(ext4_path, f)
        dst = tree_dir / f.lstrip("/")
        dst.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["debugfs", "-R", f"dump {f} {dst.resolve()}", str(ext4_path)], capture_output=True, check=True)
        data = dst.read_bytes()
        manifest["files"].append(
            {
                "path": f,
                "mode": mode,
                "uid": uid,
                "gid": gid,
                "selinux": ctx,
                "bytes": len(data),
                "sha256": sha256_bytes(data),
            }
        )

    (out_dir / "config_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def validate_config_manifest(manifest: Dict[str, object], overrides: Optional[Dict[str, Path]] = None) -> None:
    """Strictly validate config_manifest.json paths, octal modes, owners, SELinux contexts, and hashes."""
    overrides = overrides or {}
    size_mib = int(manifest.get("size_mib", 42))
    inodes = int(manifest.get("inodes", 6144))
    label = str(manifest.get("volume_label", "aosp_persist_cfg"))
    if not (1 <= size_mib <= 128):
        raise ValueError(f"Manifest size_mib out of range: {size_mib}")
    if not (128 <= inodes <= 65536):
        raise ValueError(f"Manifest inodes out of range: {inodes}")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,16}", label):
        raise ValueError(f"Invalid ext4 volume_label: {label!r}")

    def check_entry(entry: Dict[str, object], *, kind: str, allow_root: bool = False) -> None:
        path = str(entry.get("path", "/")) if allow_root else str(entry.get("path", ""))
        if allow_root and path == "/":
            pass
        else:
            if not MANIFEST_PATH_RE.fullmatch(path) or ".." in path.split("/"):
                raise ValueError(f"Invalid manifest {kind} path: {path!r}")
        mode = str(entry.get("mode", ""))
        if not re.fullmatch(r"0[0-7]{5,6}", mode):
            raise ValueError(f"Invalid octal mode {mode!r} for {path}")
        mode_val = int(mode, 8)
        expected_type = 0o040000 if kind == "dir" else 0o100000
        if (mode_val & 0o170000) != expected_type:
            raise ValueError(f"Wrong file-type bits in mode {mode!r} for {kind} {path}")
        uid = int(entry["uid"])
        gid = int(entry["gid"])
        if uid < 0 or gid < 0:
            raise ValueError(f"Negative uid/gid for {path}")
        ctx = str(entry.get("selinux", ""))
        if not SELINUX_CTX_RE.fullmatch(ctx):
            raise ValueError(f"Invalid SELinux context {ctx!r} for {path}")
        if BRAND_BYTES_RE.search(ctx.encode("ascii")) or BRAND_BYTES_RE.search(path.encode("ascii")):
            raise ValueError(f"Forbidden brand token in manifest entry {path} ({ctx})")
        if kind == "file" and path not in overrides:
            sha = str(entry.get("sha256", ""))
            if not re.fullmatch(r"[0-9a-f]{64}", sha):
                raise ValueError(f"Missing or invalid sha256 for non-overridden file {path}")
            if "bytes" not in entry or int(entry["bytes"]) < 0:
                raise ValueError(f"Missing or invalid bytes field for non-overridden file {path}")

    root_meta = manifest.get("root")
    if not isinstance(root_meta, dict):
        raise ValueError("Manifest missing root entry")
    check_entry(root_meta, kind="dir", allow_root=True)
    for d in manifest.get("dirs", []):
        check_entry(d, kind="dir")
    for f in manifest.get("files", []):
        check_entry(f, kind="file")


def _verify_built_config_ext4(
    ext4_path: Path,
    manifest: Dict[str, object],
    expected_hashes: Dict[str, str],
    work_dir: Path,
) -> None:
    """Re-walk the built ext4 image via debugfs and verify exact dir/file set, stats, contexts, and SHA-256."""
    actual_dirs: List[str] = []
    actual_files: List[str] = []
    _walk_debugfs(ext4_path, "/", actual_dirs, actual_files)
    want_dirs = sorted(d["path"] for d in manifest["dirs"])
    want_files = sorted(f["path"] for f in manifest["files"])
    if sorted(actual_dirs) != want_dirs:
        raise RuntimeError(f"config.ext4 dir set mismatch: extra={set(actual_dirs)-set(want_dirs)} missing={set(want_dirs)-set(actual_dirs)}")
    if sorted(actual_files) != want_files:
        raise RuntimeError(f"config.ext4 file set mismatch: extra={set(actual_files)-set(want_files)} missing={set(want_files)-set(actual_files)}")

    for path, meta in [("/", manifest["root"])] + [(d["path"], d) for d in manifest["dirs"]]:
        mode, uid, gid, ctx = _parse_debugfs_stat(ext4_path, path)
        if (mode, uid, gid, ctx) != (meta["mode"], int(meta["uid"]), int(meta["gid"]), meta["selinux"]):
            raise RuntimeError(f"config.ext4 stat mismatch on {path}: got {(mode, uid, gid, ctx)}")

    verify_dir = work_dir / "cfg_readback"
    verify_dir.mkdir(parents=True, exist_ok=True)
    for idx, f in enumerate(manifest["files"]):
        fp = f["path"]
        mode, uid, gid, ctx = _parse_debugfs_stat(ext4_path, fp)
        if (mode, uid, gid, ctx) != (f["mode"], int(f["uid"]), int(f["gid"]), f["selinux"]):
            raise RuntimeError(f"config.ext4 stat mismatch on {fp}: got {(mode, uid, gid, ctx)}")
        rb = verify_dir / f"rb_{idx}.bin"
        subprocess.run(["debugfs", "-R", f"dump {fp} {rb}", str(ext4_path)], capture_output=True, check=True)
        got_sha = sha256_bytes(rb.read_bytes())
        if got_sha != expected_hashes[fp]:
            raise RuntimeError(f"config.ext4 readback digest mismatch on {fp}: got={got_sha} want={expected_hashes[fp]}")
    shutil.rmtree(verify_dir)


def build_config_ext4_from_tree(
    tree_dir: Path,
    manifest: Dict[str, object],
    out_ext4: Path,
    work_dir: Path,
    *,
    overrides: Optional[Dict[str, Path]] = None,
) -> Path:
    """Build a deterministic, verified zero-slack config.ext4 directly from a declarative tree and manifest."""
    overrides = overrides or {}
    validate_config_manifest(manifest, overrides=overrides)
    size_mib = int(manifest.get("size_mib", 42))
    inodes = int(manifest.get("inodes", 6144))
    label = str(manifest.get("volume_label", "aosp_persist_cfg"))
    det_env = _ext4_deterministic_env()

    out_ext4.write_bytes(bytes(size_mib * 1024 * 1024))
    subprocess.run(
        [
            "mke2fs",
            "-q",
            "-t",
            "ext4",
            "-b",
            "4096",
            "-I",
            "256",
            "-N",
            str(inodes),
            "-L",
            label,
            "-U",
            CONFIG_EXT4_UUID,
            "-E",
            f"hash_seed={CONFIG_EXT4_HASH_SEED}",
            "-O",
            "^has_journal,^metadata_csum",
            "-F",
            str(out_ext4),
        ],
        env=det_env,
        check=True,
    )

    ctx_dir = work_dir / "cfg_ctx"
    ctx_dir.mkdir(parents=True, exist_ok=True)
    ctx_cache: Dict[str, Path] = {}

    def ctx_file(ctx: str) -> Path:
        if ctx not in ctx_cache:
            p = ctx_dir / f"ctx_{len(ctx_cache)}.bin"
            p.write_bytes(ctx.encode("ascii") + b"\x00")
            ctx_cache[ctx] = p
        return ctx_cache[ctx]

    root_meta = manifest["root"]
    cmds = [
        f"set_inode_field / mode {root_meta['mode']}",
        f"set_inode_field / uid {root_meta['uid']}",
        f"set_inode_field / gid {root_meta['gid']}",
        f"ea_set -f {ctx_file(root_meta['selinux']).resolve()} / security.selinux",
    ]

    for d in sorted(manifest["dirs"], key=lambda x: x["path"]):
        dp = d["path"]
        cmds.extend(
            [
                f"mkdir {dp}",
                f"set_inode_field {dp} mode {d['mode']}",
                f"set_inode_field {dp} uid {d['uid']}",
                f"set_inode_field {dp} gid {d['gid']}",
                f"ea_set -f {ctx_file(d['selinux']).resolve()} {dp} security.selinux",
            ]
        )

    known_paths = {f["path"] for f in manifest["files"]}
    unknown_overrides = sorted(set(overrides) - known_paths)
    if unknown_overrides:
        raise ValueError(f"Unknown config.ext4 override path(s): {unknown_overrides}")

    expected_hashes: Dict[str, str] = {}
    tree_resolved = tree_dir.resolve()
    for idx, f in enumerate(sorted(manifest["files"], key=lambda x: x["path"])):
        fp = f["path"]
        if fp in overrides:
            src = overrides[fp]
        else:
            src = (tree_resolved / fp.lstrip("/")).resolve()
            if tree_resolved not in src.parents:
                raise ValueError(f"Config tree path escapes tree_dir: {fp}")
        if not src.is_file():
            raise FileNotFoundError(f"Missing config tree file for {fp}: {src}")
        raw_bytes = src.read_bytes()
        got_sha = sha256_bytes(raw_bytes)
        if fp not in overrides:
            if got_sha != f["sha256"]:
                raise ValueError(f"Config tree digest mismatch for {fp}: got={got_sha} want={f['sha256']}")
            if len(raw_bytes) != int(f["bytes"]):
                raise ValueError(f"Config tree byte-length mismatch for {fp}: got={len(raw_bytes)} want={f['bytes']}")
        expected_hashes[fp] = got_sha
        # Copy to a space-free staging path for debugfs write safety.
        staged = ctx_dir / f"file_{idx}.bin"
        staged.write_bytes(raw_bytes)
        cmds.extend(
            [
                f"write {staged.resolve()} {fp}",
                f"set_inode_field {fp} mode {f['mode']}",
                f"set_inode_field {fp} uid {f['uid']}",
                f"set_inode_field {fp} gid {f['gid']}",
                f"ea_set -f {ctx_file(f['selinux']).resolve()} {fp} security.selinux",
            ]
        )

    cmd_file = work_dir / "build_cfg.debugfs"
    cmd_file.write_text("\n".join(cmds) + "\n", encoding="utf-8")
    r = subprocess.run(
        ["debugfs", "-w", "-f", str(cmd_file), str(out_ext4)],
        env=det_env,
        capture_output=True,
        text=True,
        check=True,
    )
    bad = [ln for ln in r.stderr.splitlines() if ln.strip() and not ln.startswith("debugfs ")]
    if bad:
        raise RuntimeError(f"debugfs failed: {bad[:5]}")
    subprocess.run(["e2fsck", "-fn", str(out_ext4)], env=det_env, capture_output=True, check=True)
    _verify_built_config_ext4(out_ext4, manifest, expected_hashes, work_dir)
    return out_ext4


def build_ram_host_ext4(out_ext4: Path, work_dir: Path) -> bytes:
    """Build a deterministic, verified zero-slack 48 MiB ext4 zram host image labeled aosp_ram_host."""
    det_env = _ext4_deterministic_env()
    out_ext4.write_bytes(bytes(48 * 1024 * 1024))
    subprocess.run(
        [
            "mke2fs",
            "-q",
            "-t",
            "ext4",
            "-b",
            "4096",
            "-I",
            "256",
            "-N",
            "12288",
            "-L",
            "aosp_ram_host",
            "-U",
            RAM_HOST_EXT4_UUID,
            "-E",
            f"hash_seed={RAM_HOST_EXT4_HASH_SEED}",
            "-O",
            "^has_journal,^metadata_csum",
            "-F",
            str(out_ext4),
        ],
        env=det_env,
        check=True,
    )
    empty_file = work_dir / "empty-fstab.ext4"
    empty_file.write_bytes(b"")
    ctx_file = work_dir / "ramhost-ctx.bin"
    ctx_file.write_bytes(b"u:object_r:shell_data_file:s0\x00")
    cmd_file = work_dir / "ramhost.debugfs"
    cmd_file.write_text(
        "\n".join(
            [
                f"write {empty_file.resolve()} /fstab.ext4",
                "set_inode_field /fstab.ext4 mode 0100600",
                "set_inode_field /fstab.ext4 uid 0",
                "set_inode_field /fstab.ext4 gid 0",
                f"ea_set -f {ctx_file.resolve()} /fstab.ext4 security.selinux",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    r = subprocess.run(
        ["debugfs", "-w", "-f", str(cmd_file), str(out_ext4)],
        env=det_env,
        capture_output=True,
        text=True,
        check=True,
    )
    bad = [ln for ln in r.stderr.splitlines() if ln.strip() and not ln.startswith("debugfs ")]
    if bad:
        raise RuntimeError(f"debugfs ram_host failed: {bad[:5]}")
    subprocess.run(["e2fsck", "-fn", str(out_ext4)], env=det_env, capture_output=True, check=True)
    mode, uid, gid, ctx = _parse_debugfs_stat(out_ext4, "/fstab.ext4")
    if (mode, uid, gid, ctx) != ("0100600", 0, 0, "u:object_r:shell_data_file:s0"):
        raise RuntimeError(f"ram_host /fstab.ext4 readback mismatch: {(mode, uid, gid, ctx)}")
    return out_ext4.read_bytes()


def normalize_adb_pubkey(raw_key: str) -> str:
    """Validate an Android RSA-2048 adbkey.pub (524 B decoded, len=64) and sanitize its comment."""
    lines = [ln.strip() for ln in raw_key.splitlines() if ln.strip()]
    if len(lines) != 1:
        raise ValueError(f"Expected exactly 1 non-empty key line in adbkey.pub, got {len(lines)}")
    key_b64 = lines[0].split()[0]
    try:
        decoded = base64.b64decode(key_b64, validate=True)
    except Exception as exc:
        raise ValueError("Invalid base64 payload in adbkey.pub") from exc
    if len(decoded) != 524 or struct.unpack_from("<I", decoded, 0)[0] != 64:
        raise ValueError(f"Invalid Android RSAPublicKey struct in adbkey.pub (len={len(decoded)})")
    return f"{key_b64} aosp-xr@local\n"


def compile_aosp_stage_c_init(
    *,
    startup_rc: str,
    adb_pubkey: str,
    present_config_paths: Sequence[str],
    vndk30_offset: int,
    vndk30_size: int,
    clang_bin: Path,
    sysroot: Path,
    work_dir: Path,
) -> bytes:
    """Compile freestanding ARM64 PID 1 (aosp_stage_c_init.c) from clean source."""
    if vndk30_offset <= 0 or vndk30_offset % PAGE_SIZE != 0:
        raise ValueError(f"Invalid vndk30_offset: {vndk30_offset}")
    if vndk30_size <= 0 or vndk30_size % PAGE_SIZE != 0:
        raise ValueError(f"Invalid vndk30_size: {vndk30_size}")
    clean_adb_key = normalize_adb_pubkey(adb_pubkey)

    staged = work_dir / "init_src"
    shutil.copytree(SCRIPT_DIR / "src", staged)

    c_src = patch_aosp_init_overlays_for_manifest(
        (staged / "aosp_stage_c_init.c").read_text(encoding="utf-8"),
        present_config_paths,
    )
    (staged / "aosp_stage_c_init.c").write_text(c_src, encoding="utf-8")

    sp4_p = staged / "aosp_sp4.h"
    h = sp4_p.read_text(encoding="utf-8")
    prefix = "static const char aosp_closed_startup[] = "
    a = h.index(prefix)
    b = h.index("\n#endif", a)
    sp4_p.write_text(h[:a] + prefix + '"' + c_escape(startup_rc) + '";' + h[b:], encoding="utf-8")

    (staged / "aosp_adb_seed.h").write_text(
        "#ifndef AOSP_ADB_SEED_H\n#define AOSP_ADB_SEED_H\n"
        f'static const char aosp_seed_adb_keys[] = "{c_escape(clean_adb_key)}";\n'
        "#endif\n",
        encoding="utf-8",
    )

    exe = work_dir / "stage_c_init"
    subprocess.run(
        [
            str(clang_bin),
            "--target=aarch64-linux-android34",
            f"--sysroot={sysroot}",
            "-fuse-ld=lld",
            "-Os",
            "-static",
            "-nostdlib",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-unwind-tables",
            "-fno-asynchronous-unwind-tables",
            "-mgeneral-regs-only",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-unused-parameter",
            f"-DAOSP_VNDK30_APEX_OFFSET={vndk30_offset}ULL",
            f"-DAOSP_VNDK30_APEX_SIZE={vndk30_size}ULL",
            f"-ffile-prefix-map={staged.resolve()}=aosp_init",
            f"-ffile-prefix-map={sysroot.resolve()}=sysroot",
            "-Wl,-e,_start",
            "-Wl,--build-id=none",
            "-Wl,-z,max-page-size=4096",
            str(staged / "aosp_stage_c_init.c"),
            "-o",
            str(exe),
        ],
        check=True,
    )
    result = exe.read_bytes()
    if startup_rc.encode("utf-8") + b"\x00" not in result or clean_adb_key.strip().encode("utf-8") not in result:
        raise ValueError("Compiled stage_c_init missing embedded startup.rc or adb key")
    return result


def verify_relay_elf_mmu_off_safety(llvm_objdump: str, relay_elf: Path) -> Dict[str, object]:
    """Audit the entire linked relay ELF disassembly for ARM64 MMU-off strict-alignment and ISA rules."""
    dis = subprocess.check_output([llvm_objdump, "-d", str(relay_elf)], text=True)
    current_fn = ""
    fn_insns: Dict[str, List[str]] = {}
    forbidden_simd_fp = re.compile(
        r"\t(fmov|fadd|fsub|fmul|fdiv|fcmp|ld1|st1|dup|movi|ldr\s+[qdvhs]\d|str\s+[qdvhs]\d|ldp\s+[qdvhs]\d|stp\s+[qdvhs]\d)\b"
    )
    forbidden_atomic = re.compile(r"\t(ldxr|stxr|ldaxr|stlxr|ldar|stlr|cas\w*|swp\w*|ldadd\w*|stadd\w*)\b")
    wide_mem = re.compile(r"\t(ldr|str|ldp|stp|ldur|stur)\s")
    simd_hits: List[str] = []
    atomic_hits: List[str] = []
    for ln in dis.splitlines():
        m_fn = re.match(r"^[0-9a-f]+\s+<([^>]+)>:$", ln)
        if m_fn:
            current_fn = m_fn.group(1)
            fn_insns.setdefault(current_fn, [])
            continue
        if current_fn and "\t" in ln:
            fn_insns[current_fn].append(ln)
            if forbidden_simd_fp.search(ln):
                simd_hits.append(f"{current_fn}: {ln.strip()}")
            if forbidden_atomic.search(ln):
                atomic_hits.append(f"{current_fn}: {ln.strip()}")
    if simd_hits:
        raise RuntimeError(f"Forbidden SIMD/FP instructions in relay ELF: {simd_hits[:5]}")
    if atomic_hits:
        raise RuntimeError(f"Forbidden exclusive/atomic instructions in relay ELF: {atomic_hits[:5]}")
    for fn_name in ("rbe32", "rbe64", "wbe32", "wbe64"):
        insns = fn_insns.get(fn_name, [])
        if not insns:
            raise RuntimeError(f"Missing {fn_name} in relay ELF disassembly")
        bad = [x.strip() for x in insns if wide_mem.search(x)]
        if bad:
            raise RuntimeError(f"{fn_name} emitted wide non-byte memory access under MMU-off build: {bad}")
    sha_insns = fn_insns.get("sha256_transform", []) + fn_insns.get("b1_sha256_update", [])
    bad_sha_x1 = [
        x.strip() for x in sha_insns if re.search(r"\t(ldr|ldp|ldur)\s+[wx]\d+,\s*\[x1\b", x)
    ]
    if bad_sha_x1:
        raise RuntimeError(f"SHA-256 emitted wide load directly from unaligned input pointer: {bad_sha_x1}")
    return {
        "strict_align_enabled": True,
        "audited_functions": len(fn_insns),
        "rbe_wbe_byte_only_verified": True,
        "simd_fp_instruction_count": 0,
        "exclusive_atomic_instruction_count": 0,
    }


def verify_target_relay_caps(llvm_objdump: str, relay_elf: Path) -> Dict[str, object]:
    """Verify compiled target AArch64 relay ELF layout_plan/candidate_ok encode 70 MiB span and 24 MiB ramdisk cap."""
    dis = subprocess.check_output(
        [llvm_objdump, "-d", "--disassemble-symbols=layout_plan,candidate_ok", str(relay_elf)],
        text=True,
    )
    has_70m_span_bound = ("#-0x4600001" in dis) and ("#0xfba0, lsl #16" in dis)
    has_24m_rd = "#0x1800000" in dis
    has_46m_rel = "#0x2e00000" in dis
    if not (has_70m_span_bound and has_24m_rd and has_46m_rel):
        raise RuntimeError(
            f"Target relay ELF missing widened 70M/24M/46M immediates: "
            f"span={has_70m_span_bound} rd={has_24m_rd} rel={has_46m_rel}"
        )
    return {
        "target_elf_has_70m_span_imm": has_70m_span_bound,
        "target_elf_has_24m_ramdisk_imm": has_24m_rd,
        "target_elf_has_46m_ramdisk_rel_imm": has_46m_rel,
    }


def compile_stage_c_relay(
    *,
    kernel: bytes,
    fdt: bytes,
    ramdisk: bytes,
    relay_b1_dir: Path,
    relay_cfg_dir: Path,
    toolchain_dir: Path,
    work_dir: Path,
) -> Tuple[bytes, Dict[str, int], Dict[str, object], Dict[str, object]]:
    """Compile and audit the slot-agnostic ARM64 bare-metal Stage-C relay ELF."""
    src = work_dir / "relay_src"
    src.mkdir(parents=True)
    for p in relay_b1_dir.iterdir():
        if p.is_file():
            shutil.copyfile(p, src / p.name)
    for p in relay_cfg_dir.iterdir():
        if p.is_file() and p.name != "host_test_stage_c.c":
            shutil.copyfile(p, src / p.name)

    payloads = (kernel, fdt, ramdisk)
    pins_h = work_dir / "pins.h"
    pins_h.write_text(
        "#pragma once\n"
        + "".join(f"#define B1_{k}_BYTES {len(d)}u\n" for k, d in zip(("KERNEL", "FDT", "RAMDISK"), payloads))
        + "static const uint8_t payload_pins[3][32]={"
        + ",".join("{" + ",".join(str(x) for x in hashlib.sha256(d).digest()) + "}" for d in payloads)
        + "};\n",
        encoding="utf-8",
    )

    flags = [
        "--target=aarch64-none-elf",
        "-std=c11",
        "-O2",
        "-g0",
        "-ffreestanding",
        "-fno-builtin",
        "-fno-stack-protector",
        "-fno-pic",
        "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables",
        "-mgeneral-regs-only",
        "-mstrict-align",
        "-mno-outline-atomics",
        "-Wall",
        "-Wextra",
        "-Werror",
        f"-I{work_dir}",
        f"-I{relay_b1_dir / 'freestanding'}",
        f"-I{src}",
        "-DB1_COMPILE_KERNEL_ENTRY_AUTH=UINT64_C(0)",
        "-DB1_COMPILE_PSCI_RESET_AUTH=UINT64_C(0)",
    ]
    names = ("entry.S", "core.c", "runtime.c", "payload.c", "relay.c", "bundle.c", "b1_sha256.c", "b1_sha256_asm.S")
    objs: List[Path] = []
    for name in names:
        obj = work_dir / f"{name}.o"
        fl = [x for x in flags if x != "-std=c11"] if name.endswith(".S") else flags
        subprocess.run([str(toolchain_dir / "clang"), *fl, "-c", str(src / name), "-o", str(obj)], check=True)
        objs.append(obj)

    elf = work_dir / "relay.elf"
    subprocess.run(
        [
            str(toolchain_dir / "ld.lld"),
            "-static",
            "--no-undefined",
            "--fatal-warnings",
            "--build-id=none",
            "-T",
            str(relay_b1_dir / "link.ld"),
            *[str(p) for p in objs],
            "-o",
            str(elf),
        ],
        check=True,
    )

    text = subprocess.check_output([str(toolchain_dir / "llvm-readelf"), "-h", "-l", "-r", "-d", str(elf)], text=True)
    if "There are no relocations" not in text or "INTERP" in text or "(NEEDED)" in text:
        raise RuntimeError("Relay ELF failed static/no-relocation check")
    isa = verify_relay_elf_mmu_off_safety(str(toolchain_dir / "llvm-objdump"), elf)
    caps = verify_target_relay_caps(str(toolchain_dir / "llvm-objdump"), elf)

    for obj in objs:
        rel = subprocess.check_output([str(toolchain_dir / "llvm-readelf"), "-r", str(obj)], text=True)
        hits = [x for x in rel.splitlines() if "R_AARCH64_ABS" in x]
        if obj.name == "entry.S.o":
            if len(hits) != 1 or "__engine_end" not in hits[0]:
                raise RuntimeError(f"Unexpected entry.S relocations: {hits}")
        elif hits:
            raise RuntimeError(f"Unexpected absolute relocations in {obj.name}: {hits}")

    sym = {
        line.split()[-1]: int(line.split()[0], 16)
        for line in subprocess.check_output([str(toolchain_dir / "llvm-nm"), "-n", str(elf)], text=True).splitlines()
        if len(line.split()) == 3
    }
    elf_bytes = elf.read_bytes()
    engine = bytearray(ENGINE_CAP)
    file_backed_spans: List[Tuple[int, int]] = []
    phoff = struct.unpack_from("<Q", elf_bytes, 32)[0]
    stride, num = struct.unpack_from("<HH", elf_bytes, 54)
    for i in range(num):
        typ, _flags, off, va, _pa, fs, ms, _al = struct.unpack_from("<II6Q", elf_bytes, phoff + i * stride)
        if typ == 1:
            if va + ms > len(engine):
                raise RuntimeError(f"Relay PT_LOAD overflows 4 MiB engine cap: va=0x{va:x} ms=0x{ms:x}")
            engine[va : va + fs] = elf_bytes[off : off + fs]
            file_backed_spans.append((va, va + fs))

    def _assert_in_file_backed(sym_name: str, length: int) -> None:
        addr = sym[sym_name]
        if not any(lo <= addr and addr + length <= hi for lo, hi in file_backed_spans):
            raise RuntimeError(f"Relay symbol {sym_name} (0x{addr:x}+{length}) outside file-backed PT_LOAD")

    _assert_in_file_backed("bundle_info", BUNDLE_BYTES)
    if any(engine[sym["bundle_info"] : sym["bundle_info"] + BUNDLE_BYTES]):
        raise RuntimeError("Relay bundle_info slot is not zero-initialized")
    for gate_name in ("kernel_entry_authorized", "psci_reset_on_error_authorized"):
        _assert_in_file_backed(gate_name, 8)
        if struct.unpack_from("<Q", engine, sym[gate_name])[0] != 0:
            raise RuntimeError(f"Review-only relay gate {gate_name} is non-zero")
    return bytes(engine), sym, isa, caps


def build_ramdisk_cpio(
    *,
    init_bin: bytes,
    init_stock_bin: bytes,
    config_sp4: bytes,
    ram_host_sp4: bytes,
    gsi_pubkeys: Dict[str, bytes],
    fstab_bytes: bytes,
) -> bytes:
    """Assemble the deterministic 16-entry Stage-C newc CPIO ramdisk."""
    required_keys = ("q-gsi.avbpubkey", "r-gsi.avbpubkey", "s-gsi.avbpubkey")
    for k in required_keys:
        if k not in gsi_pubkeys or len(gsi_pubkeys[k]) == 0:
            raise ValueError(f"Missing GSI public key: {k}")

    def entry(ino: int, mode: int, nlink: int, data: bytes) -> List[int]:
        return [ino, mode, 0, 0, nlink, 0, len(data), 0, 0, 0, 0, 0, 0]

    items: List[Tuple[str, List[int], bytes]] = [
        ("apex", entry(1, 0o040755, 2, b""), b""),
        ("avb", entry(2, 0o040755, 2, b""), b""),
        ("avb/q-gsi.avbpubkey", entry(3, 0o100644, 1, gsi_pubkeys["q-gsi.avbpubkey"]), gsi_pubkeys["q-gsi.avbpubkey"]),
        ("avb/r-gsi.avbpubkey", entry(4, 0o100644, 1, gsi_pubkeys["r-gsi.avbpubkey"]), gsi_pubkeys["r-gsi.avbpubkey"]),
        ("avb/s-gsi.avbpubkey", entry(5, 0o100644, 1, gsi_pubkeys["s-gsi.avbpubkey"]), gsi_pubkeys["s-gsi.avbpubkey"]),
        ("debug_ramdisk", entry(6, 0o040755, 2, b""), b""),
        ("dev", entry(7, 0o040755, 2, b""), b""),
        ("fstab.qcom", entry(8, 0o100640, 1, fstab_bytes), fstab_bytes),
        ("init", entry(9, 0o100750, 1, init_bin), init_bin),
        ("init.stock", entry(10, 0o100750, 1, init_stock_bin), init_stock_bin),
        ("mnt", entry(11, 0o040755, 2, b""), b""),
        ("aosp_ram_fstab.sp4", entry(12, 0o100400, 1, config_sp4), config_sp4),
        ("proc", entry(13, 0o040755, 2, b""), b""),
        ("sys", entry(14, 0o040755, 2, b""), b""),
        ("aosp_ram_host.sp4", entry(15, 0o100400, 1, ram_host_sp4), ram_host_sp4),
        ("TRAILER!!!", entry(0, 0, 1, b""), b""),
    ]
    rd = pack_cpio(items)
    if len(rd) > RAMDISK_CAP:
        raise ValueError(f"Ramdisk {len(rd)} exceeds 24 MiB cap ({RAMDISK_CAP})")
    # Round-trip verify CPIO framing immediately.
    parsed = unpack_cpio(rd)
    if len(parsed) != len(items):
        raise RuntimeError("CPIO round-trip entry count mismatch")
    return rd


def assemble_carrier(engine: bytes, bundle_off: int, kernel: bytes, fdt: bytes, ramdisk: bytes) -> bytes:
    """Pack relay engine + 4K-aligned (kernel, fdt, ramdisk) payloads + bundle descriptor."""
    if len(engine) != ENGINE_CAP:
        raise ValueError(f"Unexpected relay engine size: {len(engine)}")
    ko = ENGINE_CAP
    fo = align_up(ko + len(kernel), PAGE_SIZE)
    ro = align_up(fo + len(fdt), PAGE_SIZE)
    total = align_up(ro + len(ramdisk), PAGE_SIZE)
    if total > CARRIER_CAP:
        raise ValueError(f"Carrier {total} exceeds 64 MiB cap ({CARRIER_CAP})")

    carrier = bytearray(total)
    carrier[0:ENGINE_CAP] = engine
    carrier[ko : ko + len(kernel)] = kernel
    carrier[fo : fo + len(fdt)] = fdt
    carrier[ro : ro + len(ramdisk)] = ramdisk

    bundle = struct.pack("<3Q", BUNDLE_MAGIC, 1, total) + b"".join(
        struct.pack("<2Q", off, len(data)) + hashlib.sha256(data).digest()
        for off, data in ((ko, kernel), (fo, fdt), (ro, ramdisk))
    )
    carrier[bundle_off : bundle_off + len(bundle)] = bundle
    # Linux ARM64 Image header image_size field at offset 16 so ABL loads the entire carrier.
    struct.pack_into("<Q", carrier, 16, total)
    return bytes(carrier)


def _parse_overrides(raw_list: Sequence[str]) -> Dict[str, Path]:
    out: Dict[str, Path] = {}
    for item in raw_list:
        if "=" not in item:
            raise ValueError(f"Invalid --override {item!r}; expected /dest/path=/host/path")
        dst, src = item.split("=", 1)
        if not dst.startswith("/"):
            raise ValueError(f"Override destination must start with '/': {dst!r}")
        out[dst] = Path(src).expanduser().resolve()
    return out


def cmd_export_config(args: argparse.Namespace) -> int:
    manifest = export_config_tree(args.ext4.resolve(), args.out.resolve())
    print(
        json.dumps(
            {
                "exported_dir": str(args.out.resolve()),
                "dirs": len(manifest["dirs"]),
                "files": len(manifest["files"]),
            },
            indent=2,
        )
    )
    return 0


def cmd_build(args: argparse.Namespace) -> int:
    # Validate mutually exclusive arguments before creating directories or running compiles.
    if args.optics_init and args.avb_pubkey:
        raise ValueError("Specify either --optics-init or --avb-pubkey, not both")
    if args.avb_pubkey and not args.libavb_dir:
        raise ValueError("--libavb-dir is required when --avb-pubkey is specified")
    if bool(args.fdt_965) == bool(args.dtbo_965):
        raise ValueError("Specify exactly one of --fdt-965 or --dtbo-965")

    out_dir = args.out.resolve()
    if out_dir.exists():
        raise FileExistsError(f"Refusing to overwrite existing output dir: {out_dir}")
    if any(c.isspace() for c in str(out_dir)):
        raise ValueError(f"Output path must not contain whitespace: {out_dir}")
    out_dir.mkdir(parents=True)

    forbidden_paths = [str(Path.home()), str(out_dir)]
    manifest = json.loads(args.config_manifest.resolve().read_text(encoding="utf-8"))
    overrides = _parse_overrides(args.override or [])
    if args.startup_rc:
        overrides["/startup.rc"] = args.startup_rc.resolve()
    if args.optics_init:
        overrides["/vive_optics_init"] = args.optics_init.resolve()
    elif args.avb_pubkey:
        compiled_optics = compile_vive_optics_init(
            avb_pubkey_bytes=args.avb_pubkey.resolve().read_bytes(),
            libavb_dir=args.libavb_dir.resolve(),
            clang_bin=args.toolchain_dir.resolve() / "clang",
            sysroot=args.sysroot.resolve(),
            work_dir=out_dir,
            crt_dir=args.crt_dir.resolve() if args.crt_dir else None,
        )
        assert_zero_brand_and_host_paths(compiled_optics, label="vive_optics_init", forbidden_paths=forbidden_paths)
        optics_out = out_dir / "vive_optics_init.built"
        optics_out.write_bytes(compiled_optics)
        overrides["/vive_optics_init"] = optics_out

    startup_src = overrides.get("/startup.rc", args.config_tree.resolve() / "startup.rc")
    startup_text = startup_src.read_text(encoding="utf-8")
    if "${ro.boot.slot_suffix}" not in startup_text:
        raise ValueError("startup.rc must use slot-agnostic ${ro.boot.slot_suffix} firmware mounts")
    assert_zero_brand_and_host_paths(startup_text.encode("utf-8"), label="startup.rc", forbidden_paths=forbidden_paths)

    adb_pubkey = args.adb_pubkey.resolve().read_text(encoding="utf-8")
    clean_adb_key = normalize_adb_pubkey(adb_pubkey)

    # 1. Extract raw .965 kernel and .738 loader DTB + os_version directly from clean boot images.
    boot_965_bytes = args.boot_965.resolve().read_bytes()
    boot_738_bytes = args.boot_738.resolve().read_bytes()
    kernel = extract_boot_v2_kernel(boot_965_bytes)
    loader_dtb, dtb_addr = extract_boot_v2_dtb(boot_738_bytes)
    boot_os_version = extract_boot_v2_os_version(boot_738_bytes) or DEFAULT_OS_VERSION

    # 2. Load or merge coherent .965 FDT (optionally applying ABL XPU no-map guard).
    if args.fdt_965:
        fdt_bytes = args.fdt_965.resolve().read_bytes()
        validate_fdt_blob(fdt_bytes, label="fdt-965")
    else:
        fdt_bytes = merge_fdt_from_965_images(
            boot_965_bytes,
            args.dtbo_965.resolve().read_bytes(),
            out_dir,
            base_index=args.base_dtb_index,
            overlay_index=args.dtbo_index,
        )
    if args.guard_abl_xpu_region:
        fdt_bytes = patch_fdt_xpu_guard(fdt_bytes, out_dir)
    assert_zero_brand_and_host_paths(fdt_bytes, label="fdt_965", forbidden_paths=forbidden_paths)

    # 3. Build deterministic, verified zero-slack config.ext4 and aosp_ram_host.ext4.
    cfg_ext4 = build_config_ext4_from_tree(
        args.config_tree.resolve(),
        manifest,
        out_dir / "config.ext4",
        out_dir,
        overrides=overrides,
    )
    cfg_ext4_bytes = cfg_ext4.read_bytes()
    assert_zero_brand_and_host_paths(cfg_ext4_bytes, label="config.ext4", forbidden_paths=forbidden_paths)
    ram_host_bytes = build_ram_host_ext4(out_dir / "aosp_ram_host.ext4", out_dir)
    assert_zero_brand_and_host_paths(ram_host_bytes, label="aosp_ram_host.ext4", forbidden_paths=forbidden_paths)
    config_sp4 = pack_sp4(cfg_ext4_bytes)
    ram_host_sp4 = pack_sp4(ram_host_bytes)

    # 4. Compile freestanding ARM64 PID 1 (aosp_stage_c_init.c) with user adbkey.pub & startup.rc.
    present_paths = [d["path"] for d in manifest["dirs"]] + [f["path"] for f in manifest["files"]]
    tc_dir = args.toolchain_dir.resolve()
    init_bin = compile_aosp_stage_c_init(
        startup_rc=startup_text,
        adb_pubkey=adb_pubkey,
        present_config_paths=present_paths,
        vndk30_offset=args.vndk30_offset,
        vndk30_size=args.vndk30_size,
        clang_bin=tc_dir / "clang",
        sysroot=args.sysroot.resolve(),
        work_dir=out_dir,
    )
    assert_zero_brand_and_host_paths(init_bin, label="stage_c_init", forbidden_paths=forbidden_paths)

    # 5. Pack clean CPIO ramdisk (defaulting init.stock + GSI pubkeys directly from --boot-738).
    auto_init_stock: Optional[bytes] = None
    auto_gsi: Optional[Dict[str, bytes]] = None
    if args.init_stock is None or args.gsi_pubkeys_dir is None:
        auto_init_stock, auto_gsi = extract_boot_v2_ramdisk_assets(boot_738_bytes)
    if args.gsi_pubkeys_dir is not None:
        gsi_dir = args.gsi_pubkeys_dir.resolve()
        gsi_pubkeys = {
            name: (gsi_dir / name).read_bytes()
            for name in ("q-gsi.avbpubkey", "r-gsi.avbpubkey", "s-gsi.avbpubkey")
        }
    else:
        assert auto_gsi is not None
        gsi_pubkeys = auto_gsi
    init_stock_bytes = args.init_stock.resolve().read_bytes() if args.init_stock is not None else auto_init_stock
    assert init_stock_bytes is not None
    ramdisk = build_ramdisk_cpio(
        init_bin=init_bin,
        init_stock_bin=init_stock_bytes,
        config_sp4=config_sp4,
        ram_host_sp4=ram_host_sp4,
        gsi_pubkeys=gsi_pubkeys,
        fstab_bytes=generate_first_stage_fstab(),
    )
    assert_zero_brand_and_host_paths(
        gzip.decompress(ramdisk),
        label="ramdisk.cpio",
        forbidden_paths=forbidden_paths,
    )

    # 6. Compile slot-agnostic ARM64 bare-metal relay & assemble carrier.bin.
    engine, sym, isa, caps = compile_stage_c_relay(
        kernel=kernel,
        fdt=fdt_bytes,
        ramdisk=ramdisk,
        relay_b1_dir=args.relay_b1_dir.resolve(),
        relay_cfg_dir=args.relay_cfg_dir.resolve(),
        toolchain_dir=tc_dir,
        work_dir=out_dir,
    )
    assert_zero_brand_and_host_paths(engine, label="relay.elf", forbidden_paths=forbidden_paths)
    carrier = assemble_carrier(engine, sym["bundle_info"], kernel, fdt_bytes, ramdisk)
    (out_dir / "carrier.bin").write_bytes(carrier)

    # 7. Wrap review-only boot_img v2 (0/0 dual gates).
    review_img = build_boot_v2_image(carrier, loader_dtb, dtb_addr=dtb_addr, os_version=boot_os_version)
    assert_zero_brand_and_host_paths(
        review_img[:PAGE_SIZE],
        label="boot_clean_review.img header",
        forbidden_paths=forbidden_paths,
    )
    review_path = out_dir / "boot_clean_review.img"
    review_path.write_bytes(review_img)
    (out_dir / "startup.rc").write_text(startup_text, encoding="utf-8")

    source_commit, source_dirty = _git_provenance(REPO_ROOT)
    optics_path = overrides.get("/vive_optics_init", args.config_tree.resolve() / "vive_optics_init")
    result: Dict[str, object] = {
        "builder": "build_clean_boot.py",
        "source_commit": source_commit,
        "source_dirty": source_dirty,
        "parent_image": None,
        "slot_agnostic": True,
        "os_version": hex(boot_os_version),
        "guard_abl_xpu_region": bool(args.guard_abl_xpu_region),
        "base_dtb_index": args.base_dtb_index if args.dtbo_965 else None,
        "dtbo_index": args.dtbo_index if args.dtbo_965 else None,
        "kernel_sha256": sha256_bytes(kernel),
        "kernel_bytes": len(kernel),
        "fdt_sha256": sha256_bytes(fdt_bytes),
        "fdt_bytes": len(fdt_bytes),
        "loader_dtb_sha256": sha256_bytes(loader_dtb),
        "loader_dtb_bytes": len(loader_dtb),
        "loader_dtb_addr": hex(dtb_addr),
        "config_ext4_sha256": sha256_bytes(cfg_ext4_bytes),
        "ram_host_ext4_sha256": sha256_bytes(ram_host_bytes),
        "startup_sha256": sha256_bytes(startup_text.encode("utf-8")),
        "adb_pubkey_sha256": sha256_bytes(clean_adb_key.encode("utf-8")),
        "init_sha256": sha256_bytes(init_bin),
        "init_stock_sha256": sha256_bytes(init_stock_bytes),
        "optics_init_sha256": sha256_bytes(optics_path.read_bytes()) if optics_path.is_file() else None,
        "gsi_pubkeys_sha256": {k: sha256_bytes(v) for k, v in gsi_pubkeys.items()},
        "overrides_sha256": {k: sha256_bytes(v.read_bytes()) for k, v in sorted(overrides.items())},
        "ramdisk_sha256": sha256_bytes(ramdisk),
        "ramdisk_bytes": len(ramdisk),
        "carrier_sha256": sha256_bytes(carrier),
        "carrier_bytes": len(carrier),
        "review_sha256": sha256_bytes(review_img),
        "review_bytes": len(review_img),
        "relay_symbols": {
            k: hex(sym[k])
            for k in ("bundle_info", "kernel_entry_authorized", "psci_reset_on_error_authorized")
        },
        "isa_audit": isa,
        "caps_audit": caps,
        "stage": "review-only",
    }

    if args.authorize_live_gates:
        live_img, changed = authorize_live_boot_image(
            review_img,
            kernel_entry_sym=sym["kernel_entry_authorized"],
            psci_reset_sym=sym["psci_reset_on_error_authorized"],
        )
        assert_zero_brand_and_host_paths(
            live_img[:PAGE_SIZE],
            label="boot_clean_live_RAM.img header",
            forbidden_paths=forbidden_paths,
        )
        live_path = out_dir / "boot_clean_live_RAM.img"
        live_path.write_bytes(live_img)
        result["stage"] = "live-ram-candidate"
        result["live_sha256"] = sha256_bytes(live_img)
        result["live_bytes"] = len(live_img)
        result["authorized_byte_delta"] = len(changed)

    (out_dir / "manifest.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


def build_boot_avb_footer_cmd(
    *,
    avbtool_bin: str,
    boot_img: Path,
    avb_key_pem: Path,
    startup_sha256: str,
    delivery: str = "slot_installed",
    boot_partition_size: int = 100663296,
) -> List[str]:
    """Build the avbtool add_hash_footer command carrying vive_optics_init's required delivery/startup props."""
    if not re.fullmatch(r"[0-9a-f]{64}", startup_sha256):
        raise ValueError(f"Invalid startup_sha256 digest: {startup_sha256!r}")
    if delivery != "slot_installed":
        raise ValueError(f"Unsupported delivery token {delivery!r}; expected 'slot_installed'")
    if boot_partition_size <= 0 or boot_partition_size % PAGE_SIZE != 0:
        raise ValueError(f"Invalid boot_partition_size: {boot_partition_size}")
    return [
        avbtool_bin,
        "add_hash_footer",
        "--image",
        str(boot_img),
        "--partition_name",
        "boot",
        "--partition_size",
        str(boot_partition_size),
        "--algorithm",
        "SHA256_RSA4096",
        "--key",
        str(avb_key_pem),
        "--hash_algorithm",
        "sha256",
        "--rollback_index",
        "0",
        "--prop",
        "com.android.build.boot.os_version:10",
        "--prop",
        "com.android.build.boot.security_patch:2023-02-05",
        "--prop",
        f"aosp.boot_delivery:{delivery}",
        "--prop",
        f"aosp.boot_startup_sha256:{startup_sha256}",
    ]


def cmd_sign_kit(args: argparse.Namespace) -> int:
    """Sign boot.img with authenticated delivery/startup props, assemble vbmeta.img, and verify 9-image AVB."""
    boot_src = args.boot_img.expanduser().resolve()
    startup_rc = args.startup_rc.expanduser().resolve()
    parts_dir = args.partitions_dir.expanduser().resolve()
    dsp_965 = args.dsp_965.expanduser().resolve()
    modem_965 = args.modem_965.expanduser().resolve()
    anchor_dtbo = args.anchor_dtbo.expanduser().resolve()
    anchor_recovery = args.anchor_recovery.expanduser().resolve()
    avb_key = args.avb_key.expanduser().resolve()
    out_dir = args.out_dir.expanduser().resolve()

    for req in (boot_src, startup_rc, dsp_965, modem_965, anchor_dtbo, anchor_recovery, avb_key):
        if not req.is_file():
            raise FileNotFoundError(f"Missing required input: {req}")
    for pname in ("system.img", "product.img", "vendor.img", "odm.img", "vbmeta_system.img"):
        if not (parts_dir / pname).is_file():
            raise FileNotFoundError(f"Missing required baked partition: {parts_dir / pname}")
    if out_dir.exists():
        raise FileExistsError(f"Refusing to overwrite existing output directory: {out_dir}")

    startup_sha = sha256_bytes(startup_rc.read_bytes())
    out_dir.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix="aosp_sign_kit_") as td:
        tdp = Path(td)
        avb_pub = args.avb_pubkey.expanduser().resolve() if args.avb_pubkey else (tdp / "user.avbpubkey")
        if not args.avb_pubkey:
            subprocess.run(
                [args.avbtool, "extract_public_key", "--key", str(avb_key), "--output", str(avb_pub)],
                check=True,
            )
        pub_pem = args.avb_pub_pem.expanduser().resolve() if args.avb_pub_pem else (tdp / "user.pub.pem")
        if not args.avb_pub_pem:
            subprocess.run(
                ["openssl", "pkey", "-passin", "pass:", "-in", str(avb_key), "-pubout", "-out", str(pub_pem)],
                check=True,
            )

        boot_dst = out_dir / "boot.img"
        shutil.copyfile(boot_src, boot_dst)
        subprocess.run(
            build_boot_avb_footer_cmd(
                avbtool_bin=args.avbtool,
                boot_img=boot_dst,
                avb_key_pem=avb_key,
                startup_sha256=startup_sha,
                delivery=args.delivery,
                boot_partition_size=args.boot_partition_size,
            ),
            check=True,
        )
        info_out = subprocess.check_output([args.avbtool, "info_image", "--image", str(boot_dst)], text=True)
        for prop_k, prop_v in (
            ("aosp.boot_delivery", args.delivery),
            ("aosp.boot_startup_sha256", startup_sha),
        ):
            if f"Prop: {prop_k} -> '{prop_v}'" not in info_out:
                raise RuntimeError(f"Signed boot.img missing required AVB prop {prop_k}={prop_v}")

        for pname in ("system.img", "product.img", "vendor.img", "odm.img", "vbmeta_system.img"):
            (out_dir / pname).symlink_to(parts_dir / pname)
        (out_dir / "dsp.img").symlink_to(dsp_965)
        (out_dir / "modem.img").symlink_to(modem_965)

        vbmeta_dst = out_dir / "vbmeta.img"
        subprocess.run(
            [
                args.avbtool,
                "make_vbmeta_image",
                "--output",
                str(vbmeta_dst),
                "--algorithm",
                "SHA256_RSA4096",
                "--key",
                str(avb_key),
                "--rollback_index",
                "0",
                "--padding_size",
                "4096",
                "--chain_partition",
                f"vbmeta_system:2:{avb_pub}",
                "--include_descriptors_from_image",
                str(boot_dst),
                "--include_descriptors_from_image",
                str(anchor_dtbo),
                "--include_descriptors_from_image",
                str(anchor_recovery),
                "--include_descriptors_from_image",
                str(out_dir / "vendor.img"),
                "--include_descriptors_from_image",
                str(out_dir / "odm.img"),
            ],
            check=True,
        )

        # Offline recursive 9-image verification including read-only anchors.
        vdir = tdp / "verify"
        vdir.mkdir()
        for pname in ("vbmeta.img", "vbmeta_system.img", "boot.img", "system.img", "product.img", "vendor.img", "odm.img"):
            (vdir / pname).symlink_to((out_dir / pname).resolve())
        (vdir / "dtbo.img").symlink_to(anchor_dtbo)
        (vdir / "recovery.img").symlink_to(anchor_recovery)
        subprocess.run(
            [
                args.avbtool,
                "verify_image",
                "--image",
                str(vdir / "vbmeta.img"),
                "--key",
                str(pub_pem),
                "--follow_chain_partitions",
            ],
            check=True,
        )

    manifest = {
        "builder": "build_clean_boot.py sign-kit",
        "delivery": args.delivery,
        "startup_sha256": startup_sha,
        "boot_sha256": sha256_bytes(boot_dst.read_bytes()),
        "vbmeta_sha256": sha256_bytes(vbmeta_dst.read_bytes()),
        "offline_9image_avb_verify": "PASS",
    }
    (out_dir / "kit_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    ex = sub.add_parser("export-config", help="Export an ext4 config image to a declarative tree + manifest")
    ex.add_argument("--ext4", type=Path, required=True)
    ex.add_argument("--out", type=Path, required=True)
    ex.set_defaults(func=cmd_export_config)

    bd = sub.add_parser("build", help="Assemble a clean slot-agnostic Stage-C boot.img from scratch")
    bd.add_argument("--boot-965", type=Path, required=True, help="Reconstructed .965 boot.img (kernel + base DTB source)")
    bd.add_argument("--boot-738", type=Path, required=True, help="Stock .738 boot.img (loader DTB source)")
    bd.add_argument("--fdt-965", type=Path, help="Pre-merged coherent .965 FDT (mutually exclusive with --dtbo-965)")
    bd.add_argument("--dtbo-965", type=Path, help="Reconstructed .965 dtbo.img to merge with boot-965 base DTB via fdtoverlay")
    bd.add_argument("--base-dtb-index", type=int, default=0, help="Base DTB index in --boot-965 (default: 0)")
    bd.add_argument("--dtbo-index", type=int, default=5, help="Overlay index in --dtbo-965 (default: 5)")
    bd.add_argument("--guard-abl-xpu-region", action="store_true", help="Inject XPU no-map reserved-memory guard")
    bd.add_argument("--init-stock", type=Path, default=None, help="Optional stock .738 first_stage_init (auto-extracted from --boot-738 if omitted)")
    bd.add_argument("--gsi-pubkeys-dir", type=Path, default=None, help="Optional dir with {q,r,s}-gsi.avbpubkey (auto-extracted from --boot-738 if omitted)")
    bd.add_argument("--config-tree", type=Path, required=True, help="Declarative config tree directory")
    bd.add_argument("--config-manifest", type=Path, required=True, help="Declarative config_manifest.json")
    bd.add_argument("--startup-rc", type=Path, help="Optional override for /startup.rc")
    bd.add_argument("--optics-init", type=Path, help="Optional precompiled override for /vive_optics_init")
    bd.add_argument("--avb-pubkey", type=Path, help="Compile /vive_optics_init pinning this user AVB .avbpubkey")
    bd.add_argument("--libavb-dir", type=Path, help="Path to AOSP libavb C sources (required with --avb-pubkey)")
    bd.add_argument("--crt-dir", type=Path, help="Optional directory containing crtbegin_dynamic.o & crtend_android.o")
    bd.add_argument("--override", action="append", default=[], help="Extra /dst=/host/file override(s)")
    bd.add_argument("--adb-pubkey", type=Path, required=True, help="User adbkey.pub to embed in PID 1")
    bd.add_argument("--vndk30-offset", type=int, required=True, help="4K-aligned payload offset in com.android.vndk.v30.apex")
    bd.add_argument("--vndk30-size", type=int, required=True, help="4K-aligned payload size in com.android.vndk.v30.apex")
    bd.add_argument("--toolchain-dir", type=Path, required=True, help="Directory with clang, ld.lld, llvm-readelf, llvm-objdump, llvm-nm")
    bd.add_argument("--sysroot", type=Path, required=True, help="Android NDK/Soong sysroot for freestanding PID 1")
    bd.add_argument(
        "--relay-b1-dir",
        type=Path,
        default=SCRIPT_DIR / "relay_support",
        help="Path to freestanding bare-metal relay support headers/linker script",
    )
    bd.add_argument(
        "--relay-cfg-dir",
        type=Path,
        default=REPO_ROOT / "experiments/foundation-965-stage-c/relay_cfg",
        help="Path to Stage C slot-agnostic relay_cfg sources",
    )
    bd.add_argument("--out", type=Path, required=True, help="New output directory")
    bd.add_argument("--authorize-live-gates", action="store_true", help="Also emit live RAM candidate with dual auth tokens")
    bd.set_defaults(func=cmd_build)

    sk = sub.add_parser("sign-kit", help="Sign boot.img with delivery/startup AVB props, assemble vbmeta.img, and verify 9-image AVB")
    sk.add_argument("--boot-img", type=Path, required=True, help="Live-authorized boot_clean_live_RAM.img")
    sk.add_argument("--startup-rc", type=Path, required=True, help="Exact startup.rc embedded in boot.img")
    sk.add_argument("--partitions-dir", type=Path, required=True, help="Output directory from bake_aosp_xr_partitions.py")
    sk.add_argument("--dsp-965", type=Path, required=True, help="Reconstructed .965 dsp.img")
    sk.add_argument("--modem-965", type=Path, required=True, help="Reconstructed .965 modem.img")
    sk.add_argument("--anchor-dtbo", type=Path, required=True, help="Stock .738 anchor dtbo.img")
    sk.add_argument("--anchor-recovery", type=Path, required=True, help="Stock .738 anchor recovery.img")
    sk.add_argument("--avb-key", type=Path, required=True, help="User RSA-4096 AVB private key PEM")
    sk.add_argument("--avb-pubkey", type=Path, default=None, help="Optional .avbpubkey (auto-extracted if omitted)")
    sk.add_argument("--avb-pub-pem", type=Path, default=None, help="Optional public PEM (auto-extracted if omitted)")
    sk.add_argument("--avbtool", default="avbtool", help="Path to avbtool binary")
    sk.add_argument("--delivery", default="slot_installed", help="Authenticated boot delivery property (default: slot_installed)")
    sk.add_argument("--boot-partition-size", type=int, default=100663296, help="Boot partition size in bytes (default: 96 MiB)")
    sk.add_argument("--out-dir", type=Path, required=True, help="New output directory for installer-ready images")
    sk.set_defaults(func=cmd_sign_kit)
    return ap


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
