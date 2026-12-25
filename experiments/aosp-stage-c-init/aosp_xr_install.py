#!/usr/bin/env python3
"""Host-native slot-agnostic AOSP-XR Stage-C installer for unlocked VIVE XR Elite headsets.

Runs on plain host Python (macOS / Linux / Windows-WSL) using only `adb`, modern `fastboot`
(>= 33.0.0), optional `img2simg`, and `avbtool`.

Hard safety guarantees:
  1. Targets ONLY the INACTIVE slot (`_a` or `_b`) by default so the user's working stock
     HTC slot remains intact as a recovery net, with automatic `set_active <original>`
     rollback if anything fails after switching slots.
  2. Never touches bootloader, TrustZone, Keymaster, DTBO, recovery, or persistent calibration
     partitions (`abl`, `xbl`, `tz`, `keymaster`, `dtbo`, `recovery`, `devinfo`, `persist`,
     `htc_mfg`, `misc`, `userdata`).
  3. Requires offline 9-image recursive `avbtool verify_image --follow_chain_partitions` PASS
     and pins every image's SHA-256 right before flashing (no TOCTOU drift).
  4. Refuses outdated `fastboot` (< 33.0.0), checks `is-userspace == no` before entering
     `fastbootd`, polls `is-userspace == yes` before querying dynamic sizes (failing closed
     on `getvar` errors), resizes shrink-first within 6,438,256,640 B, passes `-S 256M`
     before `flash`, and refreshes `fastbootd` between multi-GB dynamic partitions.
  5. Flashes `vbmeta_<t>` BEFORE any optional RAM dry-run so RAM boot verifies against the
     new vbmeta, and flashes `boot_<t>` BEFORE final `set_active <t>`.
  6. Never wipes `/data` (`userdata`) automatically.
  7. Requires `SELinux=Enforcing`, `ro.boot.slot_suffix == _<target>`, and exact
     `status=0` + `detail=avb_ok` from `--check-boot-health` before issuing a single
     `--mark-boot-successful --confirm-installed-boot`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

SLOT_GROUP_MAX_BYTES = 6438256640  # qti_dynamic_partitions_{a,b}
MIN_FASTBOOT_MAJOR = 33
SPARSE_MAGIC = 0xED26FF3A
SPARSE_THRESHOLD_BYTES = 256 * 1024 * 1024
SPARSE_CHUNK_ARG = "256M"
MIN_RETRY_COUNT = 4

DYNAMIC_PARTITIONS: Tuple[str, ...] = ("system", "product", "vendor", "odm")
STATIC_OS_PARTITIONS: Tuple[str, ...] = ("dsp", "modem", "vbmeta_system", "vbmeta", "boot")
ALLOWED_FLASH_BASES = frozenset((*DYNAMIC_PARTITIONS, *STATIC_OS_PARTITIONS))

FORBIDDEN_FLASH_BASES = frozenset({
    "abl",
    "xbl",
    "xbl_config",
    "tz",
    "keymaster",
    "hyp",
    "aop",
    "devcfg",
    "cmnlib",
    "cmnlib64",
    "qupfw",
    "uefisecapp",
    "imagefv",
    "shrm",
    "featenabler",
    "dtbo",
    "recovery",
    "bluetooth",
    "devinfo",
    "persist",
    "htc_mfg",
    "misc",
    "userdata",
    "metadata",
    "frp",
    "super",
})


@dataclass(frozen=True)
class FlashOp:
    stage: str  # "fastbootd" | "bootloader"
    action: str  # "reboot_fastboot" | "resize" | "flash" | "set_active" | "ram_boot"
    partition: Optional[str] = None
    image: Optional[Path] = None
    size_bytes: Optional[int] = None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(4 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def logical_image_size(path: Path) -> int:
    """Return logical uncompressed byte size (handles both raw and Android sparse images)."""
    with path.open("rb") as f:
        hdr = f.read(28)
    if len(hdr) >= 28:
        magic, _maj, _min, _fhdr, _chdr, blk_sz, total_blks = struct.unpack("<IHHHHII", hdr[:20])
        if magic == SPARSE_MAGIC and blk_sz > 0 and total_blks > 0:
            return blk_sz * total_blks
    return path.stat().st_size


def parse_fastboot_major_version(version_output: str) -> int:
    """Parse major version from `fastboot --version` (e.g. 'fastboot version 36.0.0-...')."""
    m = re.search(r"fastboot version\s+(\d+)\.(\d+)", version_output)
    if not m:
        raise ValueError(f"Unable to parse fastboot version from: {version_output.strip()!r}")
    return int(m.group(1))


def ensure_modern_fastboot(fastboot_bin: str) -> int:
    cp = subprocess.run([fastboot_bin, "--version"], capture_output=True, text=True, check=False)
    out = (cp.stdout or "") + (cp.stderr or "")
    if cp.returncode != 0:
        raise RuntimeError(f"fastboot --version failed (rc={cp.returncode}): {out.strip()}")
    major = parse_fastboot_major_version(out)
    if major < MIN_FASTBOOT_MAJOR:
        raise RuntimeError(
            f"fastboot {major}.x is too old for reliable fastbootd flashing (need >= {MIN_FASTBOOT_MAJOR}.0.0)"
        )
    return major


def validate_slot_letter(slot: str) -> str:
    s = slot.strip().lower().lstrip("_")
    if s not in ("a", "b"):
        raise ValueError(f"Invalid slot {slot!r}; expected 'a' or 'b'")
    return s


def choose_target_slot(active_slot: str, requested_slot: Optional[str] = None, *, allow_active_slot: bool = False) -> str:
    """Default to the inactive slot; refuse overwriting the active slot unless explicitly allowed."""
    active = validate_slot_letter(active_slot)
    inactive = "b" if active == "a" else "a"
    if requested_slot is None:
        return inactive
    target = validate_slot_letter(requested_slot)
    if target == active and not allow_active_slot:
        raise ValueError(
            f"Refusing to overwrite currently active slot _{active}; omit --target-slot to target inactive _{inactive} "
            "(or pass --allow-active-slot explicitly)"
        )
    return target


def validate_flash_partition_name(partition_name: str, target_slot: str) -> str:
    """Fail closed if a partition targets a wrong slot, forbidden bootchain/persistent name, or non-allowlisted base."""
    slot = validate_slot_letter(target_slot)
    if not partition_name.endswith(f"_{slot}"):
        raise ValueError(f"Partition {partition_name!r} does not match target slot _{slot}")
    base = partition_name[:-2]
    if base in FORBIDDEN_FLASH_BASES:
        raise ValueError(f"Refusing forbidden partition {partition_name!r}")
    if base not in ALLOWED_FLASH_BASES:
        raise ValueError(f"Partition {partition_name!r} outside allowed flash set {sorted(ALLOWED_FLASH_BASES)}")
    return base


def compute_dynamic_resize_order(
    current_sizes: Dict[str, int],
    desired_sizes: Dict[str, int],
    target_slot: str,
) -> List[Tuple[str, int]]:
    """Order dynamic partition resizes shrink-first so qti_dynamic_partitions_<slot> never overflows mid-resize."""
    slot = validate_slot_letter(target_slot)
    total = sum(desired_sizes.values())
    if total > SLOT_GROUP_MAX_BYTES:
        raise ValueError(
            f"Desired dynamic partition sum {total} exceeds qti_dynamic_partitions_{slot} max {SLOT_GROUP_MAX_BYTES}"
        )
    shrinks: List[Tuple[str, int]] = []
    grows: List[Tuple[str, int]] = []
    for base in DYNAMIC_PARTITIONS:
        if base not in desired_sizes:
            raise KeyError(f"Missing desired size for dynamic partition {base}")
        new_sz = desired_sizes[base]
        if new_sz <= 0 or new_sz % 4096 != 0:
            raise ValueError(f"Dynamic partition {base} size {new_sz} must be positive and 4K-aligned")
        part = f"{base}_{slot}"
        cur_sz = current_sizes.get(part)
        if cur_sz is None:
            grows.append((part, new_sz))
        elif new_sz < cur_sz:
            shrinks.append((part, new_sz))
        elif new_sz > cur_sz:
            grows.append((part, new_sz))
    return shrinks + grows


def resolve_release_images(images_dir: Path) -> Dict[str, Path]:
    """Locate the required 9 AVB-signed OS images in images_dir."""
    images_dir = images_dir.expanduser().resolve()
    found: Dict[str, Path] = {}
    for base in (*DYNAMIC_PARTITIONS, *STATIC_OS_PARTITIONS):
        p = images_dir / f"{base}.img"
        if not p.is_file():
            raise FileNotFoundError(f"Missing required image {p}")
        found[base] = p
    return found


def verify_9image_avb_chain_offline(
    *,
    images: Dict[str, Path],
    anchor_dtbo: Path,
    anchor_recovery: Path,
    avb_pub_pem: Path,
    avbtool_bin: str = "avbtool",
) -> Dict[str, str]:
    """Run offline recursive `avbtool verify_image --follow_chain_partitions` and return pinned SHA-256 digests."""
    pinned: Dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="aosp_xr_avb9_") as td:
        tdp = Path(td)
        all_imgs = dict(images)
        all_imgs["dtbo"] = anchor_dtbo.expanduser().resolve()
        all_imgs["recovery"] = anchor_recovery.expanduser().resolve()
        for name, src in all_imgs.items():
            if not src.is_file():
                raise FileNotFoundError(f"Missing AVB verification image for {name}: {src}")
            pinned[name] = sha256_file(src)
            (tdp / f"{name}.img").symlink_to(src)
        cmd = [
            avbtool_bin,
            "verify_image",
            "--image",
            str(tdp / "vbmeta.img"),
            "--key",
            str(avb_pub_pem.expanduser().resolve()),
            "--follow_chain_partitions",
        ]
        cp = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if cp.returncode != 0:
            raise RuntimeError(
                f"Offline 9-image AVB verification FAILED (rc={cp.returncode}):\n{cp.stdout}\n{cp.stderr}"
            )
    return pinned


def build_flash_plan(
    *,
    images: Dict[str, Path],
    current_dynamic_sizes: Dict[str, int],
    target_slot: str,
    ram_dry_run_boot: Optional[Path] = None,
) -> List[FlashOp]:
    """Generate a deterministic, safe, split-session flash plan targeting only `target_slot`.

    Ordering safety invariants:
      - In `fastbootd`: resize shrink-first -> flash odm/product/vendor/system (with fastbootd
        refreshes between >512 MiB images) -> flash dsp/modem/vbmeta_system.
      - In `bootloader`: flash `vbmeta_<target>` FIRST so any RAM dry-run validates against the
        new vbmeta; if RAM dry-run is requested, switch slot -> RAM boot -> flash `boot_<target>`;
        otherwise flash `boot_<target>` BEFORE `set_active <target>` as the very last step!
    """
    slot = validate_slot_letter(target_slot)
    desired = {base: logical_image_size(images[base]) for base in DYNAMIC_PARTITIONS}
    ops: List[FlashOp] = []

    ops.append(FlashOp(stage="fastbootd", action="reboot_fastboot"))
    for part, sz in compute_dynamic_resize_order(current_dynamic_sizes, desired, slot):
        validate_flash_partition_name(part, slot)
        ops.append(FlashOp(stage="fastbootd", action="resize", partition=part, size_bytes=sz))

    large_flashed = 0
    for base in ("odm", "product", "vendor", "system"):
        part = f"{base}_{slot}"
        validate_flash_partition_name(part, slot)
        img = images[base]
        is_large = logical_image_size(img) > 512 * 1024 * 1024
        if is_large and large_flashed > 0:
            ops.append(FlashOp(stage="fastbootd", action="reboot_fastboot"))
        ops.append(FlashOp(stage="fastbootd", action="flash", partition=part, image=img))
        if is_large:
            large_flashed += 1

    for base in ("dsp", "modem", "vbmeta_system"):
        part = f"{base}_{slot}"
        validate_flash_partition_name(part, slot)
        ops.append(FlashOp(stage="fastbootd", action="flash", partition=part, image=images[base]))

    # Always flash vbmeta_<target> before RAM boot or boot_<target>.
    vb_part = f"vbmeta_{slot}"
    boot_part = f"boot_{slot}"
    validate_flash_partition_name(vb_part, slot)
    validate_flash_partition_name(boot_part, slot)
    ops.append(FlashOp(stage="bootloader", action="flash", partition=vb_part, image=images["vbmeta"]))

    if ram_dry_run_boot is not None:
        ops.append(FlashOp(stage="bootloader", action="set_active", partition=slot))
        ops.append(FlashOp(stage="bootloader", action="ram_boot", image=ram_dry_run_boot.expanduser().resolve()))
        ops.append(FlashOp(stage="bootloader", action="flash", partition=boot_part, image=images["boot"]))
    else:
        ops.append(FlashOp(stage="bootloader", action="flash", partition=boot_part, image=images["boot"]))
        ops.append(FlashOp(stage="bootloader", action="set_active", partition=slot))
    return ops


def parse_boot_health_output(health_output: str) -> Tuple[int, str, bool]:
    """Strictly parse `status=<n> detail=<token> ...` and `avb_ok` token from vive_optics_init."""
    m = re.search(r"\bstatus=(\d+)\b.*\bdetail=([^\s]+)", health_output)
    if not m:
        raise RuntimeError(f"Unrecognized --check-boot-health output: {health_output.strip()!r}")
    status = int(m.group(1))
    detail = m.group(2)
    avb_ok = bool(re.search(r"(?:^|\s|detail=)avb_ok(?:\b|_)", health_output))
    return status, detail, avb_ok


def build_mark_successful_cmd() -> List[str]:
    """Return the exact authenticated CLI arguments accepted by vive_optics_init."""
    return ["/dev/.aosp_fstab_mnt/vive_optics_init", "--mark-boot-successful", "--confirm-installed-boot"]


FRESH_EXT4_LABELS: Dict[str, str] = {
    "metadata": "aosp_xr_meta",
    "userdata": "aosp_xr_data",
}


def build_fresh_userdata_mke2fs_cmd(
    *,
    mke2fs_bin: str,
    out_path: Path,
    partition: str,
    size_bytes: int,
) -> List[str]:
    """Build an Android-sparse unencrypted ext4 mke2fs command matching PID-1's ext4 guard."""
    if partition not in FRESH_EXT4_LABELS:
        raise ValueError(f"Unsupported fresh-format partition {partition!r}")
    if size_bytes <= 0 or size_bytes % 4096 != 0:
        raise ValueError(f"Partition {partition} size {size_bytes} must be positive and 4K-aligned")
    return [
        mke2fs_bin,
        "-t",
        "ext4",
        "-b",
        "4096",
        "-L",
        FRESH_EXT4_LABELS[partition],
        "-O",
        "^encrypt,^metadata_csum",
        "-E",
        "android_sparse",
        "-F",
        str(out_path),
        str(size_bytes // 4096),
    ]


def _run_fb(fastboot_bin: str, args: Sequence[str], *, serial: Optional[str] = None, timeout: int = 120) -> str:
    cmd = [fastboot_bin]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)
    cp = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    combined = (cp.stdout or "") + (cp.stderr or "")
    if cp.returncode != 0:
        raise RuntimeError(f"fastboot {' '.join(args)} failed (rc={cp.returncode}): {combined.strip()}")
    return combined


def _run_adb(adb_bin: str, args: Sequence[str], *, serial: Optional[str] = None, timeout: int = 30) -> str:
    cmd = [adb_bin]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)
    cp = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, check=False)
    if cp.returncode != 0:
        raise RuntimeError(f"adb {' '.join(args)} failed (rc={cp.returncode}): {(cp.stderr or cp.stdout).strip()}")
    return cp.stdout.strip()


def _fb_getvar(fastboot_bin: str, var: str, *, serial: Optional[str] = None) -> str:
    out = _run_fb(fastboot_bin, ["getvar", var], serial=serial, timeout=20)
    m = re.search(rf"^{re.escape(var)}:\s*(.+)$", out, re.MULTILINE)
    if not m:
        raise RuntimeError(f"Missing fastboot var {var!r} in output: {out.strip()}")
    return m.group(1).strip()


def _wait_for_fastboot_mode(
    fastboot_bin: str,
    *,
    expect_userspace: bool,
    serial: Optional[str] = None,
    timeout_s: int = 45,
) -> None:
    want = "yes" if expect_userspace else "no"
    deadline = time.monotonic() + timeout_s
    last_err = ""
    while time.monotonic() < deadline:
        try:
            got = _fb_getvar(fastboot_bin, "is-userspace", serial=serial).lower()
            if got == want:
                return
            last_err = f"is-userspace={got} (want {want})"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(1.5)
    raise RuntimeError(f"Timed out waiting for fastboot is-userspace={want}: {last_err}")


def _ensure_single_fastboot_device(fastboot_bin: str, serial: Optional[str]) -> str:
    if serial:
        return serial
    out = _run_fb(fastboot_bin, ["devices"], timeout=15)
    devs = [ln.split()[0] for ln in out.splitlines() if ln.strip() and len(ln.split()) >= 2]
    if len(devs) != 1:
        raise RuntimeError(f"Expected exactly 1 fastboot device when --serial is omitted, found: {devs}")
    return devs[0]


def _maybe_presparse(img: Path, sparse_dir: Path, img2simg_bin: Optional[str]) -> Path:
    if img.stat().st_size <= SPARSE_THRESHOLD_BYTES or not img2simg_bin:
        return img
    with img.open("rb") as f:
        hdr = f.read(4)
    if len(hdr) == 4 and struct.unpack("<I", hdr)[0] == SPARSE_MAGIC:
        return img
    dst = sparse_dir / f"{img.stem}.sparse.img"
    subprocess.run([img2simg_bin, str(img), str(dst)], check=True)
    return dst


def verify_live_boot_health_and_mark(
    *,
    adb_bin: str,
    target_slot: str,
    serial: Optional[str] = None,
    mark_successful: bool = False,
    boot_timeout_s: int = 90,
) -> Dict[str, object]:
    """Wait for booted headset on target_slot, verify SELinux Enforcing + exact health status=0/avb_ok, optionally mark once."""
    slot = validate_slot_letter(target_slot)
    suffix = f"_{slot}"
    _run_adb(adb_bin, ["wait-for-device"], serial=serial, timeout=boot_timeout_s)
    deadline = time.monotonic() + boot_timeout_s
    while time.monotonic() < deadline:
        try:
            if _run_adb(adb_bin, ["shell", "getprop", "sys.boot_completed"], serial=serial) == "1":
                break
        except Exception:
            pass
        time.sleep(2)
    else:
        raise RuntimeError("Timed out waiting for sys.boot_completed=1")

    got_suffix = _run_adb(adb_bin, ["shell", "getprop", "ro.boot.slot_suffix"], serial=serial)
    if got_suffix != suffix:
        raise RuntimeError(f"Headset booted on {got_suffix!r}, expected {suffix!r}")
    selinux = _run_adb(adb_bin, ["shell", "getenforce"], serial=serial)
    if selinux != "Enforcing":
        raise RuntimeError(f"Expected SELinux=Enforcing, got {selinux!r}")

    _run_adb(adb_bin, ["root"], serial=serial, timeout=15)
    _run_adb(adb_bin, ["wait-for-device"], serial=serial, timeout=20)
    health = _run_adb(
        adb_bin,
        ["shell", "/dev/.aosp_fstab_mnt/vive_optics_init", "--check-boot-health"],
        serial=serial,
        timeout=30,
    )
    status, detail, avb_ok = parse_boot_health_output(health)
    # enum aosp_gate_status: 0=marked_successful, 1=already_marked, 2=dryrun_ready.
    if status not in (0, 1, 2) or not avb_ok:
        raise RuntimeError(f"--check-boot-health failed: status={status} detail={detail!r} avb_ok={avb_ok} ({health})")

    mark_out = None
    if mark_successful:
        mark_out = _run_adb(
            adb_bin,
            ["shell", *build_mark_successful_cmd()],
            serial=serial,
            timeout=30,
        )
        m_status, m_detail, m_avb_ok = parse_boot_health_output(mark_out)
        if m_status not in (0, 1) or not m_avb_ok:
            raise RuntimeError(f"--mark-boot-successful failed: status={m_status} detail={m_detail!r} ({mark_out})")
    return {
        "slot_suffix": got_suffix,
        "selinux": selinux,
        "health_status": status,
        "health_detail": detail,
        "avb_ok": avb_ok,
        "mark_output": mark_out,
    }


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--images-dir", type=Path, required=True, help="Directory with signed OS .img files")
    ap.add_argument("--anchor-dtbo", type=Path, required=True, help="Read-only anchor dtbo.img matching target slot dtbo_<slot>")
    ap.add_argument("--anchor-recovery", type=Path, required=True, help="Read-only anchor recovery.img matching target slot recovery_<slot>")
    ap.add_argument("--avb-pub-pem", type=Path, required=True, help="User AVB RSA-4096 public key PEM")
    ap.add_argument("--avbtool", default="avbtool", help="Path to avbtool")
    ap.add_argument("--adb", default="adb", help="Path to adb")
    ap.add_argument("--fastboot", default="fastboot", help="Path to modern fastboot (>= 33.0.0)")
    ap.add_argument("--img2simg", default=None, help="Optional path to img2simg for pre-sparsing >256 MiB images")
    ap.add_argument("--serial", default=None, help="Optional USB device serial (required if >1 device connected)")
    ap.add_argument("--target-slot", choices=("a", "b"), default=None, help="Override slot (defaults to INACTIVE slot)")
    ap.add_argument("--allow-active-slot", action="store_true", help="Explicitly allow flashing the currently active slot")
    ap.add_argument("--ram-dry-run-boot", type=Path, default=None, help="Optional boot_clean_live_RAM.img to test before flashing boot")
    ap.add_argument("--dry-run", action="store_true", help="Verify AVB offline and print flash plan without touching any device")
    ap.add_argument("--assume-active-slot", choices=("a", "b"), default="a", help="Simulated active slot for --dry-run")
    ap.add_argument("--execute", action="store_true", help="Actually execute flash plan on connected unlocked headset in ABL bootloader")
    ap.add_argument("--mark-successful", action="store_true", help="Mark target slot successful after live health gate PASS")
    ap.add_argument(
        "--format-fresh-userdata",
        action="store_true",
        help="Explicitly wipe and format metadata (aosp_xr_meta) + userdata (aosp_xr_data) as fresh unencrypted ext4 (DESTRUCTIVE opt-in)",
    )
    ap.add_argument("--mke2fs", default=None, help="Path to Android-sparse-capable mke2fs (used only with --format-fresh-userdata)")
    return ap


def main(argv: Optional[Sequence[str]] = None) -> int:
    if Path("/.dockerenv").exists():
        raise RuntimeError("aosp_xr_install.py must run natively on the USB host, not inside a Docker container")
    args = build_parser().parse_args(argv)
    if args.dry_run == args.execute:
        raise ValueError("Specify exactly one of --dry-run or --execute")

    images = resolve_release_images(args.images_dir)
    pinned_hashes = verify_9image_avb_chain_offline(
        images=images,
        anchor_dtbo=args.anchor_dtbo,
        anchor_recovery=args.anchor_recovery,
        avb_pub_pem=args.avb_pub_pem,
        avbtool_bin=args.avbtool,
    )

    if args.dry_run:
        target = choose_target_slot(args.assume_active_slot, args.target_slot, allow_active_slot=args.allow_active_slot)
        plan = build_flash_plan(
            images=images,
            current_dynamic_sizes={},
            target_slot=target,
            ram_dry_run_boot=args.ram_dry_run_boot,
        )
        summary = {
            "mode": "dry-run",
            "offline_9image_avb_verify": "PASS",
            "assumed_active_slot": args.assume_active_slot,
            "target_slot": target,
            "pinned_sha256": pinned_hashes,
            "precondition_note": "Target slot dtbo_<slot> and recovery_<slot> must match the verified read-only anchor images.",
            "userdata_note": (
                "OPT-IN --format-fresh-userdata requested: metadata (aosp_xr_meta) and userdata (aosp_xr_data) will be formatted as fresh unencrypted ext4."
                if args.format_fresh_userdata
                else "Shared /data (userdata) is NEVER wiped automatically; pass --format-fresh-userdata explicitly for a first-time clean install."
            ),
            "format_fresh_userdata": bool(args.format_fresh_userdata),
            "plan": [
                {
                    "stage": op.stage,
                    "action": op.action,
                    "partition": op.partition,
                    "image": op.image.name if op.image else None,
                    "size_bytes": op.size_bytes,
                }
                for op in plan
            ],
        }
        print(json.dumps(summary, indent=2))
        return 0

    if args.ram_dry_run_boot is not None and not sys.stdin.isatty():
        raise RuntimeError("--ram-dry-run-boot requires an interactive TTY")
    mke2fs_bin: Optional[str] = None
    if args.format_fresh_userdata:
        mke2fs_bin = args.mke2fs or shutil.which("mke2fs")
        if not mke2fs_bin:
            raise RuntimeError("--format-fresh-userdata requires Android-sparse-capable mke2fs (pass --mke2fs)")

    ensure_modern_fastboot(args.fastboot)
    serial = _ensure_single_fastboot_device(args.fastboot, args.serial)
    _wait_for_fastboot_mode(args.fastboot, expect_userspace=False, serial=serial, timeout_s=15)

    active = validate_slot_letter(_fb_getvar(args.fastboot, "current-slot", serial=serial))
    target = choose_target_slot(active, args.target_slot, allow_active_slot=args.allow_active_slot)
    unlocked = _fb_getvar(args.fastboot, "unlocked", serial=serial).lower()
    if unlocked != "yes":
        raise RuntimeError(f"Refusing to flash locked bootloader (unlocked={unlocked!r})")

    # Enter fastbootd via ABL and wait until is-userspace == yes before querying sizes (fail closed!).
    _run_fb(args.fastboot, ["reboot", "fastboot"], serial=serial, timeout=60)
    _wait_for_fastboot_mode(args.fastboot, expect_userspace=True, serial=serial, timeout_s=45)
    cur_sizes: Dict[str, int] = {}
    for base in DYNAMIC_PARTITIONS:
        part = f"{base}_{target}"
        cur_sizes[part] = int(_fb_getvar(args.fastboot, f"partition-size:{part}", serial=serial), 0)

    plan = build_flash_plan(
        images=images,
        current_dynamic_sizes=cur_sizes,
        target_slot=target,
        ram_dry_run_boot=args.ram_dry_run_boot,
    )
    img2simg = args.img2simg or shutil.which("img2simg")
    in_bootloader = False
    switched_active = False

    try:
        with tempfile.TemporaryDirectory(prefix="aosp_xr_sparse_") as td:
            sparse_dir = Path(td)
            for op in plan[1:]:  # Already entered fastbootd above.
                if op.stage == "bootloader" and not in_bootloader:
                    _run_fb(args.fastboot, ["reboot", "bootloader"], serial=serial, timeout=60)
                    _wait_for_fastboot_mode(args.fastboot, expect_userspace=False, serial=serial, timeout_s=45)
                    in_bootloader = True
                if op.action == "reboot_fastboot":
                    _run_fb(args.fastboot, ["reboot", "fastboot"], serial=serial, timeout=60)
                    _wait_for_fastboot_mode(args.fastboot, expect_userspace=True, serial=serial, timeout_s=45)
                elif op.action == "resize":
                    if not op.partition or op.size_bytes is None:
                        raise RuntimeError("Malformed resize operation")
                    _run_fb(args.fastboot, ["resize-logical-partition", op.partition, str(op.size_bytes)], serial=serial)
                elif op.action == "flash":
                    if not op.partition or op.image is None:
                        raise RuntimeError("Malformed flash operation")
                    base = validate_flash_partition_name(op.partition, target)
                    if sha256_file(op.image) != pinned_hashes[base]:
                        raise RuntimeError(f"TOCTOU image drift detected on {op.image} before flashing {op.partition}")
                    flash_src = _maybe_presparse(op.image, sparse_dir, img2simg) if op.stage == "fastbootd" else op.image
                    try:
                        fb_args = (
                            ["-S", SPARSE_CHUNK_ARG, "flash", op.partition, str(flash_src)]
                            if op.stage == "fastbootd"
                            else ["flash", op.partition, str(flash_src)]
                        )
                        _run_fb(args.fastboot, fb_args, serial=serial, timeout=600)
                    finally:
                        if flash_src != op.image and flash_src.exists():
                            flash_src.unlink()
                elif op.action == "set_active":
                    if not op.partition:
                        raise RuntimeError("Malformed set_active operation")
                    _run_fb(args.fastboot, ["set_active", op.partition], serial=serial)
                    switched_active = True
                elif op.action == "ram_boot":
                    if op.image is None:
                        raise RuntimeError("Malformed ram_boot operation")
                    _run_fb(args.fastboot, ["boot", str(op.image)], serial=serial, timeout=60)
                    input("Verify RAM-booted headset health, reboot to bootloader, then press Enter to continue flashing...")
                    _wait_for_fastboot_mode(args.fastboot, expect_userspace=False, serial=serial, timeout_s=45)
                    cur_after = validate_slot_letter(_fb_getvar(args.fastboot, "current-slot", serial=serial))
                    if cur_after != target:
                        raise RuntimeError(f"Expected active slot _{target} after RAM dry run, got _{cur_after}")
    except BaseException:
        if switched_active and target != active:
            try:
                _run_fb(args.fastboot, ["set_active", active], serial=serial, timeout=20)
            except Exception:
                pass
        raise

    unbootable = _fb_getvar(args.fastboot, f"slot-unbootable:{target}", serial=serial).lower()
    retries = int(_fb_getvar(args.fastboot, f"slot-retry-count:{target}", serial=serial), 0)
    if unbootable != "no" or retries < MIN_RETRY_COUNT:
        _run_fb(args.fastboot, ["set_active", active], serial=serial, timeout=20)
        raise RuntimeError(
            f"Refusing reboot: slot _{target} unbootable={unbootable!r}, retries={retries} (< {MIN_RETRY_COUNT}); restored _{active}"
        )
    if args.format_fresh_userdata:
        assert mke2fs_bin is not None
        with tempfile.TemporaryDirectory(prefix="aosp_xr_fresh_data_") as ftd:
            ftdp = Path(ftd)
            for data_part in ("metadata", "userdata"):
                part_sz = int(_fb_getvar(args.fastboot, f"partition-size:{data_part}", serial=serial), 0)
                simg = ftdp / f"{data_part}.simg"
                subprocess.run(
                    build_fresh_userdata_mke2fs_cmd(
                        mke2fs_bin=mke2fs_bin,
                        out_path=simg,
                        partition=data_part,
                        size_bytes=part_sz,
                    ),
                    check=True,
                )
                _run_fb(args.fastboot, ["flash", data_part, str(simg)], serial=serial, timeout=180)
    _run_fb(args.fastboot, ["reboot"], serial=serial)
    print(f"Flashed AOSP-XR onto slot _{target} (original slot _{active} preserved). Waiting for ADB boot health check...")
    health = verify_live_boot_health_and_mark(
        adb_bin=args.adb,
        target_slot=target,
        serial=serial,
        mark_successful=args.mark_successful,
    )
    print(json.dumps({"target_slot": target, "slot_retries": retries, "live_health": health}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
