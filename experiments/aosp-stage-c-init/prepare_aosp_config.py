#!/usr/bin/env python3
"""Offline, zero-proprietary config tree preparer for AOSP-XR Stage-C.

Combines:
  1. The 100% Apache-2.0 precompiled indie kit (daemons, HAL shims, RRO APKs, configs)
  2. The user's offline-reconstructed HTC VIVE XR Elite 2.0.999.965 `vendor` & `odm` images
  3. The user's official Google Android XR 14 (`34_r04`) SDK zip (or extracted `system.img` disk)

Extracts all upstream binaries/configs locally, verifies exact source SHA-256 digests, applies
deterministic byte/text patches from `config_patch_spec.json`, verifies exact target SHA-256
digests, and writes a ready-to-build `tree/` + `config_manifest.json` for `aosp_xr_build.py boot`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_SPEC_PATH = SCRIPT_DIR / "config_patch_spec.json"

GPT_HEADER_MAGIC = b"EFI PART"
LP_GEOM_MAGIC = 0x616C4467
LP_META_MAGIC = 0x414C5030
LP_TARGET_LINEAR = 0
LP_TARGET_ZERO = 1


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def resolve_debugfs(explicit: Optional[str] = None) -> str:
    if explicit:
        if os.access(explicit, os.X_OK):
            return explicit
        raise FileNotFoundError(f"debugfs binary not executable: {explicit}")
    search_path = os.environ.get("PATH", "") + os.pathsep + "/usr/sbin" + os.pathsep + "/sbin"
    found = shutil.which("debugfs", path=search_path)
    if not found:
        raise FileNotFoundError("debugfs not found on PATH, /usr/sbin, or /sbin (install e2fsprogs)")
    return found


def resolve_htc_image(htc_dir: Optional[Path], explicit: Optional[Path], name: str) -> Path:
    if explicit is not None:
        p = explicit.expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Missing --{name}-965 image: {p}")
        return p
    if htc_dir is None:
        raise ValueError(f"Provide either --htc-965-dir or --{name}-965")
    base = htc_dir.expanduser().resolve()
    for cand in (f"{name}-2.0.999.965.img", f"{name}.img"):
        p = base / cand
        if p.is_file():
            return p
    raise FileNotFoundError(f"Could not find .965 {name} image in {base}")


def find_gpt_partition(disk_img: Path, part_name: str) -> Tuple[int, int]:
    """Return (byte_offset, byte_size) of a named GPT partition inside a raw disk image."""
    with disk_img.open("rb") as f:
        f.seek(512)
        hdr = f.read(92)
        if len(hdr) < 92 or hdr[:8] != GPT_HEADER_MAGIC:
            raise ValueError(f"Invalid GPT header in {disk_img}")
        part_lba, num_parts, part_sz = struct.unpack_from("<QII", hdr, 72)
        f.seek(part_lba * 512)
        for _ in range(num_parts):
            ent = f.read(part_sz)
            if len(ent) < 128 or ent[:16] == b"\x00" * 16:
                continue
            start_lba, end_lba = struct.unpack_from("<QQ", ent, 32)
            name = ent[56:128].decode("utf-16le", errors="replace").rstrip("\x00")
            if name == part_name:
                return start_lba * 512, (end_lba - start_lba + 1) * 512
    raise ValueError(f"GPT partition {part_name!r} not found in {disk_img}")


def parse_lp_extents(disk_img: Path, super_off: int) -> Dict[str, List[Tuple[int, int, int, int]]]:
    """Parse Android dynamic partition (LP) metadata extents directly from a raw super image."""
    with disk_img.open("rb") as f:
        f.seek(super_off + 4096)
        geom = f.read(4096)
        if len(geom) < 48 or struct.unpack_from("<I", geom, 0)[0] != LP_GEOM_MAGIC:
            raise ValueError(f"Invalid LP geometry magic in {disk_img} at offset {super_off + 4096}")
        meta_off = super_off + 4096 * 3
        f.seek(meta_off)
        hdr = f.read(256)
        if len(hdr) < 128 or struct.unpack_from("<I", hdr, 0)[0] != LP_META_MAGIC:
            meta_off = super_off + 4096 * 2
            f.seek(meta_off)
            hdr = f.read(256)
        if len(hdr) < 128 or struct.unpack_from("<I", hdr, 0)[0] != LP_META_MAGIC:
            raise ValueError(f"Invalid LP metadata header magic in {disk_img}")
        hdr_sz = struct.unpack_from("<I", hdr, 8)[0]
        tbl_sz = struct.unpack_from("<I", hdr, 44)[0]
        p_off, p_num, p_ent = struct.unpack_from("<III", hdr, 80)
        e_off, e_num, e_ent = struct.unpack_from("<III", hdr, 92)
        f.seek(meta_off + hdr_sz)
        tables = f.read(tbl_sz)
        extents = [struct.unpack_from("<QIQI", tables, e_off + i * e_ent) for i in range(e_num)]
        parts: Dict[str, List[Tuple[int, int, int, int]]] = {}
        for i in range(p_num):
            o = p_off + i * p_ent
            name = tables[o : o + 36].split(b"\x00", 1)[0].decode("ascii")
            _, first_ext, num_ext, _ = struct.unpack_from("<IIII", tables, o + 36)
            parts[name] = extents[first_ext : first_ext + num_ext]
        return parts


def materialize_lp_partition(
    disk_img: Path,
    super_off: int,
    extents: Sequence[Tuple[int, int, int, int]],
    out_path: Path,
) -> Path:
    with disk_img.open("rb") as src, out_path.open("wb") as dst:
        for num_sec, target_type, target_data, _ in extents:
            nbytes = num_sec * 512
            if target_type == LP_TARGET_LINEAR:
                src.seek(super_off + target_data * 512)
                rem = nbytes
                while rem > 0:
                    chunk = src.read(min(rem, 4 * 1024 * 1024))
                    if not chunk:
                        raise IOError(f"Unexpected EOF reading {disk_img}")
                    dst.write(chunk)
                    rem -= len(chunk)
            elif target_type == LP_TARGET_ZERO:
                dst.truncate(dst.tell() + nbytes)
                dst.seek(0, os.SEEK_END)
            else:
                raise ValueError(f"Unsupported LP extent target_type={target_type}")
    return out_path


def extract_ext4_file(debugfs_bin: str, img: Path, inner_path: str, tmp_dir: Path) -> bytes:
    out_p = tmp_dir / f"ext_{hashlib.sha256(f'{img}:{inner_path}'.encode()).hexdigest()[:16]}.bin"
    if out_p.exists():
        out_p.unlink()
    cp = subprocess.run(
        [debugfs_bin, "-R", f"dump {inner_path} {out_p}", str(img)],
        capture_output=True,
        text=True,
        check=False,
    )
    if cp.returncode != 0 or not out_p.is_file():
        raise RuntimeError(f"debugfs failed extracting {inner_path} from {img}: {cp.stderr.strip()}")
    data = out_p.read_bytes()
    out_p.unlink()
    return data


def extract_apex_payload(capex_bytes: bytes, tmp_dir: Path, label: str) -> Path:
    cap_p = tmp_dir / f"{label}.capex"
    cap_p.write_bytes(capex_bytes)
    with zipfile.ZipFile(cap_p) as z1:
        if "original_apex" in z1.namelist():
            orig_p = tmp_dir / f"{label}.apex"
            orig_p.write_bytes(z1.read("original_apex"))
            z2_path = orig_p
        else:
            z2_path = cap_p
    with zipfile.ZipFile(z2_path) as z2:
        pay_p = tmp_dir / f"{label}_payload.img"
        pay_p.write_bytes(z2.read("apex_payload.img"))
    return pay_p


def apply_byte_patch(src_bytes: bytes, entry: Dict[str, object]) -> bytes:
    """Apply verified offset byte-runs with strict source, pre-image, and target SHA-256 checks."""
    dest = str(entry["dest"])
    want_src_sha = str(entry["source_sha256"])
    got_src_sha = sha256_bytes(src_bytes)
    if got_src_sha != want_src_sha:
        raise ValueError(
            f"Source SHA-256 mismatch for {dest}: got {got_src_sha}, expected {want_src_sha} "
            f"(check your .965 / 34_r04 upstream inputs)"
        )
    buf = bytearray(src_bytes)
    for run in entry["runs"]:
        off = int(run["offset"])
        old_b = bytes.fromhex(str(run["old"]))
        new_b = bytes.fromhex(str(run["new"]))
        if len(old_b) != len(new_b):
            raise ValueError(f"Byte-patch length mismatch for {dest} at offset {off}")
        if off < 0 or off + len(old_b) > len(buf):
            raise ValueError(f"Byte-patch out of range for {dest} at offset {off}")
        actual = bytes(buf[off : off + len(old_b)])
        if actual != old_b:
            raise ValueError(
                f"Pre-image bytes mismatch for {dest} at offset 0x{off:x}: "
                f"got {actual.hex()}, expected {old_b.hex()}"
            )
        buf[off : off + len(new_b)] = new_b
    out = bytes(buf)
    want_dst_sha = str(entry["target_sha256"])
    got_dst_sha = sha256_bytes(out)
    if got_dst_sha != want_dst_sha:
        raise ValueError(f"Target SHA-256 mismatch after patching {dest}: got {got_dst_sha}, expected {want_dst_sha}")
    return out


def apply_text_patch(src_bytes: bytes, entry: Dict[str, object]) -> bytes:
    """Apply deterministic line-opcode edits with strict source and target SHA-256 checks."""
    dest = str(entry["dest"])
    want_src_sha = str(entry["source_sha256"])
    got_src_sha = sha256_bytes(src_bytes)
    if got_src_sha != want_src_sha:
        raise ValueError(
            f"Source SHA-256 mismatch for {dest}: got {got_src_sha}, expected {want_src_sha} "
            f"(check your .965 / 34_r04 upstream inputs)"
        )
    orig_lines = src_bytes.decode("utf-8").splitlines(keepends=True)
    out_lines: List[str] = []
    cursor = 0
    for op in entry["ops"]:
        kind = str(op["op"])
        i1 = int(op["i1"])
        if i1 < cursor or i1 > len(orig_lines):
            raise ValueError(f"Invalid line patch index i1={i1} (cursor={cursor}) for {dest}")
        out_lines.extend(orig_lines[cursor:i1])
        if kind == "delete":
            i2 = int(op["i2"])
            if i2 < i1 or i2 > len(orig_lines):
                raise ValueError(f"Invalid delete range [{i1}:{i2}] for {dest}")
            cursor = i2
        elif kind == "insert":
            out_lines.extend(str(ln) for ln in op["lines"])
            cursor = i1
        elif kind == "replace":
            i2 = int(op["i2"])
            if i2 < i1 or i2 > len(orig_lines):
                raise ValueError(f"Invalid replace range [{i1}:{i2}] for {dest}")
            out_lines.extend(str(ln) for ln in op["lines"])
            cursor = i2
        else:
            raise ValueError(f"Unknown text patch op {kind!r} for {dest}")
    out_lines.extend(orig_lines[cursor:])
    out = "".join(out_lines).encode("utf-8")
    want_dst_sha = str(entry["target_sha256"])
    got_dst_sha = sha256_bytes(out)
    if got_dst_sha != want_dst_sha:
        raise ValueError(f"Target SHA-256 mismatch after text-patching {dest}: got {got_dst_sha}, expected {want_dst_sha}")
    return out


def resolve_indie_tree_root(indie_kit_dir: Path) -> Path:
    base = indie_kit_dir.expanduser().resolve()
    if (base / "tree").is_dir():
        return base / "tree"
    if base.is_dir():
        return base
    raise FileNotFoundError(f"Indie kit directory not found: {base}")


def prepare_config(
    *,
    indie_kit_dir: Path,
    vendor_965: Path,
    odm_965: Path,
    sdk_zip: Optional[Path],
    gxr_super_img: Optional[Path],
    spec_path: Path,
    out_dir: Path,
    debugfs_bin: str,
) -> Dict[str, object]:
    if (sdk_zip is None) == (gxr_super_img is None):
        raise ValueError("Specify exactly one of --sdk-zip or --gxr-super-img")
    if out_dir.exists() and any(out_dir.iterdir()):
        raise FileExistsError(f"Output directory already exists and is non-empty: {out_dir}")

    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    indie_tree = resolve_indie_tree_root(indie_kit_dir)
    out_tree = out_dir / "tree"
    out_tree.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="aosp_xr_prep_") as td:
        tdp = Path(td)
        if sdk_zip is not None:
            disk_img = tdp / "gxr_system_disk.img"
            with zipfile.ZipFile(sdk_zip) as zf:
                member = next((n for n in zf.namelist() if n.endswith("/system.img") or n == "system.img"), None)
                if not member:
                    raise ValueError(f"Could not find arm64-v8a/system.img inside {sdk_zip}")
                with zf.open(member) as src, disk_img.open("wb") as dst:
                    shutil.copyfileobj(src, dst, length=4 * 1024 * 1024)
        else:
            disk_img = gxr_super_img.expanduser().resolve()
            if not disk_img.is_file():
                raise FileNotFoundError(f"Missing --gxr-super-img: {disk_img}")

        super_off, _ = find_gpt_partition(disk_img, "super")
        lp_parts = parse_lp_extents(disk_img, super_off)
        imgs: Dict[str, Path] = {"vendor_965": vendor_965, "odm_965": odm_965}
        for pn in ("system", "system_ext", "product"):
            if pn not in lp_parts:
                raise ValueError(f"Missing LP partition {pn!r} inside 34_r04 super image")
            imgs[f"gxr_{pn}"] = materialize_lp_partition(disk_img, super_off, lp_parts[pn], tdp / f"gxr_{pn}.img")

        adbd_capex = extract_ext4_file(debugfs_bin, imgs["gxr_system"], "/system/apex/com.android.adbd.capex", tdp)
        teth_capex = extract_ext4_file(debugfs_bin, imgs["gxr_system"], "/system/apex/com.android.tethering.capex", tdp)
        imgs["apex_adbd"] = extract_apex_payload(adbd_capex, tdp, "adbd")
        imgs["apex_tethering"] = extract_apex_payload(teth_capex, tdp, "tethering")

        materialized: Dict[str, Tuple[int, str]] = {}

        # 1. Exact upstream extracts
        for ent in spec["exact"]:
            dest = str(ent["dest"])
            data = extract_ext4_file(debugfs_bin, imgs[str(ent["source"])], str(ent["source_path"]), tdp)
            got_sha = sha256_bytes(data)
            if got_sha != str(ent["sha256"]) or len(data) != int(ent["bytes"]):
                raise ValueError(f"Exact upstream extract mismatch for {dest}: sha={got_sha} bytes={len(data)}")
            dst_p = out_tree / dest
            dst_p.parent.mkdir(parents=True, exist_ok=True)
            dst_p.write_bytes(data)
            materialized[dest] = (len(data), got_sha)

        # 2. Deterministic binary byte patches
        for ent in spec["byte_patches"]:
            dest = str(ent["dest"])
            raw = extract_ext4_file(debugfs_bin, imgs[str(ent["source"])], str(ent["source_path"]), tdp)
            patched = apply_byte_patch(raw, ent)
            dst_p = out_tree / dest
            dst_p.parent.mkdir(parents=True, exist_ok=True)
            dst_p.write_bytes(patched)
            materialized[dest] = (len(patched), sha256_bytes(patched))

        # 3. Deterministic text patches
        for ent in spec["text_patches"]:
            dest = str(ent["dest"])
            raw = extract_ext4_file(debugfs_bin, imgs[str(ent["source"])], str(ent["source_path"]), tdp)
            patched = apply_text_patch(raw, ent)
            dst_p = out_tree / dest
            dst_p.parent.mkdir(parents=True, exist_ok=True)
            dst_p.write_bytes(patched)
            materialized[dest] = (len(patched), sha256_bytes(patched))

        # 4. Copy 100% Apache-2.0 indie-kit files
        tmpl = spec["manifest_template"]
        file_attrs: Dict[str, Dict[str, object]] = tmpl["file_attrs"]
        indie_copied = 0
        for rel in sorted(file_attrs):
            if rel in materialized or rel == "vive_optics_init":
                continue
            src_p = indie_tree / rel
            if not src_p.is_file():
                raise FileNotFoundError(
                    f"Missing required Apache-2.0 indie-kit file {rel!r} under {indie_tree}"
                )
            data = src_p.read_bytes()
            dst_p = out_tree / rel
            dst_p.parent.mkdir(parents=True, exist_ok=True)
            dst_p.write_bytes(data)
            materialized[rel] = (len(data), sha256_bytes(data))
            indie_copied += 1

        # 5. Build config_manifest.json ready for `aosp_xr_build.py boot build --avb-pubkey ...`
        manifest_files: List[Dict[str, object]] = []
        for rel in sorted(file_attrs):
            attrs = file_attrs[rel]
            entry: Dict[str, object] = {
                "path": f"/{rel}",
                "mode": attrs["mode"],
                "uid": int(attrs["uid"]),
                "gid": int(attrs["gid"]),
                "selinux": attrs["selinux"],
            }
            if rel == "vive_optics_init":
                # Compiled freshly per-user by `boot build --avb-pubkey` pinning the user's AVB key.
                entry["bytes"] = 0
                entry["sha256"] = ""
            else:
                sz, digest = materialized[rel]
                entry["bytes"] = sz
                entry["sha256"] = digest
            manifest_files.append(entry)

        manifest = {
            "schema_version": tmpl["schema_version"],
            "volume_label": tmpl["volume_label"],
            "size_mib": tmpl["size_mib"],
            "inodes": tmpl["inodes"],
            "root": tmpl["root"],
            "dirs": tmpl["dirs"],
            "files": manifest_files,
        }
        manifest_path = out_dir / "config_manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

        # Also copy CRT objects if bundled in the indie kit for convenience with `--crt-dir`.
        crt_src = indie_kit_dir.expanduser().resolve() / "crt"
        crt_copied = False
        if crt_src.is_dir() and (crt_src / "crtbegin_dynamic.o").is_file() and (crt_src / "crtend_android.o").is_file():
            shutil.copytree(crt_src, out_dir / "crt")
            crt_copied = True

        report = {
            "builder": "prepare_aosp_config.py",
            "exact_upstream_files": len(spec["exact"]),
            "byte_patched_upstream_files": len(spec["byte_patches"]),
            "text_patched_upstream_files": len(spec["text_patches"]),
            "indie_kit_files": indie_copied,
            "total_materialized_files": len(materialized),
            "per_user_compiled_override": "/vive_optics_init",
            "crt_copied": crt_copied,
            "config_tree": str(out_tree),
            "config_manifest": str(manifest_path),
        }
        (out_dir / "prepare_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        return report


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--indie-kit-dir", type=Path, required=True, help="Unpacked Apache-2.0 AOSP-XR indie kit directory")
    ap.add_argument("--htc-965-dir", type=Path, default=None, help="Directory containing .965 vendor/odm images from `ota` stage")
    ap.add_argument("--vendor-965", type=Path, default=None, help="Explicit path to .965 vendor.img")
    ap.add_argument("--odm-965", type=Path, default=None, help="Explicit path to .965 odm.img")
    ap.add_argument("--sdk-zip", type=Path, default=None, help="Official Google XR 14 34_r04 SDK zip")
    ap.add_argument("--gxr-super-img", type=Path, default=None, help="Already-extracted arm64-v8a/system.img GPT disk from 34_r04 zip")
    ap.add_argument("--spec", type=Path, default=DEFAULT_SPEC_PATH, help="Path to config_patch_spec.json")
    ap.add_argument("--debugfs", default=None, help="Optional explicit path to debugfs binary")
    ap.add_argument("--out-dir", type=Path, required=True, help="New output directory for prepared config tree + config_manifest.json")
    return ap


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    vendor_965 = resolve_htc_image(args.htc_965_dir, args.vendor_965, "vendor")
    odm_965 = resolve_htc_image(args.htc_965_dir, args.odm_965, "odm")
    debugfs_bin = resolve_debugfs(args.debugfs)
    report = prepare_config(
        indie_kit_dir=args.indie_kit_dir,
        vendor_965=vendor_965,
        odm_965=odm_965,
        sdk_zip=args.sdk_zip,
        gxr_super_img=args.gxr_super_img,
        spec_path=args.spec.expanduser().resolve(),
        out_dir=args.out_dir.expanduser().resolve(),
        debugfs_bin=debugfs_bin,
    )
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
