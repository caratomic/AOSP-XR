#!/usr/bin/env python3
"""Offline, fail-closed HTC VIVE XR Elite (.508 / .738 -> .965) OTA extractor & reconstructor.

Strictly separates OS partitions from bootchain/persistent partitions:
  - ONLY allows OS partitions needed by AOSP-XR Stage-C:
      boot, dtbo, vendor, odm, system_ext, dsp, modem
  - HARD-REFUSES all bootloader, TrustZone, Keymaster, and persistent calibration/state
    partitions (abl, xbl, tz, keymaster, devinfo, persist, htc_mfg, misc, userdata, ...).
  - Authenticates every official HTC OTA zip via:
      1. ZIP CRC integrity + payload_properties.txt (FILE_HASH & METADATA_HASH)
      2. Android whole-file ZIP EOCD CMS DER signature (`openssl cms -verify`)
      3. Pinned HTC release signing public-key SHA-256 (`5e6633721fb14e03...`)
      4. Per-operation patch & source SHA-256 + final reconstructed partition SHA-256
  - Supports both direct `.738 -> .965` and two-hop `.508 -> .738 -> .965` offline builds.
"""
from __future__ import annotations

import argparse
import base64
import bz2
import collections
import hashlib
import importlib.util
import json
import lzma
import shutil
import struct
import subprocess
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

# Official public HTC CDN URLs & pinned release digests (verified offline via HTC CMS signer
# public key 5e6633721fb14e03... matching stock .738 /system/etc/security/otacerts.zip).
HTC_OTA_508_TO_738_URL = (
    "https://fotadl.htc.com/INC_EYA_DEV0001_1.0.999.508-1.0.999.738-releasecjjqyp0gny8018df.zip"
)
HTC_OTA_508_TO_738_SHA256 = "48a86c8f6a570351d49d7772c90a99faa8f1b3d1c1c247d6a10a1fafffe1bcbb"
HTC_OTA_738_TO_965_URL = (
    "https://fotadls.htc.com/INC_EYA_DEV0004_1.0.999.738-2.0.999.965-release113e4riqt4n4oluz.zip"
)
HTC_OTA_738_TO_965_SHA256 = "93379f0b91b6f425d69ec39a0c738149d238f2ffc2b8c06e4923294e1b0a593e"
HTC_SIGNER_PUBKEY_SHA256 = "5e6633721fb14e033ccff4f9d42ce22fd2a5ad4296cced0fda54888a8bb92c85"

CRAU_MAGIC = b"CrAU"
CRAU_MAJOR_V2 = 2
EXPECTED_BLOCK_SIZE = 4096

# Hard allowlist: ONLY OS/firmware-asset partitions required by AOSP-XR Stage-C.
ALLOWED_PARTITIONS = frozenset({"boot", "dtbo", "vendor", "odm", "system_ext", "dsp", "modem"})

# Explicit denylist: bootloader/TZ/KM/persistent partitions that must NEVER be extracted or flashed.
FORBIDDEN_PARTITIONS = frozenset({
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
    "multiimgoem",
    "devinfo",
    "persist",
    "htc_mfg",
    "misc",
    "userdata",
    "metadata",
    "frp",
    "vbmeta",
    "vbmeta_system",
})

# CrAU InstallOperation::Type constants.
OP_REPLACE = 0
OP_REPLACE_BZ = 1
OP_SOURCE_COPY = 4
OP_SOURCE_BSDIFF = 5
OP_ZERO = 6
OP_DISCARD = 7
OP_REPLACE_XZ = 8
OP_PUFFDIFF = 9
OP_BROTLI_BSDIFF = 10


def validate_requested_partitions(partitions: Sequence[str]) -> List[str]:
    """Fail closed if any requested partition is forbidden or outside the Stage-C OS allowlist."""
    if not partitions:
        raise ValueError("At least one partition must be specified")
    seen: List[str] = []
    for raw in partitions:
        name = raw.strip().lower()
        base = name[:-2] if name.endswith(("_a", "_b")) else name
        if base in FORBIDDEN_PARTITIONS:
            raise ValueError(f"Refusing forbidden bootchain/persistent partition: {raw!r}")
        if name not in ALLOWED_PARTITIONS:
            raise ValueError(
                f"Partition {raw!r} is outside allowed Stage-C OS set: {sorted(ALLOWED_PARTITIONS)}"
            )
        if name not in seen:
            seen.append(name)
    return seen


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(4 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def _read_varint(buf: bytes, pos: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if b < 0x80:
            return val, pos
        shift += 7
        if shift >= 70:
            raise ValueError("Varint overflow in protobuf payload")
    raise ValueError("Truncated varint in protobuf payload")


def parse_proto_fields(buf: bytes) -> Dict[int, List[object]]:
    """Minimal dependency-free protobuf wire parser for CrAU v2 DeltaArchiveManifest."""
    pos = 0
    out: Dict[int, List[object]] = collections.defaultdict(list)
    while pos < len(buf):
        key, pos = _read_varint(buf, pos)
        wire_type = key & 7
        field_num = key >> 3
        if field_num == 0:
            raise ValueError("Invalid protobuf field number 0")
        if wire_type == 0:
            val, pos = _read_varint(buf, pos)
        elif wire_type == 2:
            n, pos = _read_varint(buf, pos)
            if pos + n > len(buf):
                raise ValueError(f"Truncated length-delimited field {field_num}")
            val = buf[pos : pos + n]
            pos += n
        elif wire_type == 1:
            if pos + 8 > len(buf):
                raise ValueError(f"Truncated 64-bit field {field_num}")
            val = buf[pos : pos + 8]
            pos += 8
        elif wire_type == 5:
            if pos + 4 > len(buf):
                raise ValueError(f"Truncated 32-bit field {field_num}")
            val = buf[pos : pos + 4]
            pos += 4
        else:
            raise ValueError(f"Unsupported protobuf wire type {wire_type}")
        out[field_num].append(val)
    return out


def parse_extent(raw_extent: bytes, block_size: int = EXPECTED_BLOCK_SIZE) -> Tuple[int, int]:
    ef = parse_proto_fields(raw_extent)
    start_block = int(ef[1][0]) if ef[1] else 0
    num_blocks = int(ef[2][0]) if ef[2] else 0
    return start_block * block_size, num_blocks * block_size


def parse_crau_header(header_bytes: bytes) -> Tuple[int, int, int]:
    if len(header_bytes) < 24:
        raise ValueError("Truncated CrAU payload header")
    magic, major, manifest_size, sig_size = struct.unpack_from(">4sQQI", header_bytes, 0)
    if magic != CRAU_MAGIC or major != CRAU_MAJOR_V2:
        raise ValueError(f"Unsupported payload header: magic={magic!r} major={major}")
    return major, manifest_size, sig_size


def extract_zip_eocd_cms_signature(ota_zip: Path) -> Tuple[bytes, int, int]:
    """Extract and strictly validate Android signapk whole-file CMS DER signature from ZIP EOCD.

    Returns `(der_sig, signed_len, eocd_offset)` while blocking ZIP comment EOCD polyglot attacks:
      - Verifies EOCD comment_len field matches the 2-byte footer comment_size
      - Rejects any secondary `PK\\x05\\x06` signature inside `eocd[4:]` (comment payload)
      - Verifies central directory ends exactly at `eocd_offset` and inside `signed_len`
    """
    total_size = ota_zip.stat().st_size
    if total_size < 28:
        raise ValueError(f"OTA zip too small: {total_size}")
    with ota_zip.open("rb") as f:
        f.seek(-6, 2)
        sig_start_from_end, marker, comment_size = struct.unpack("<H2sH", f.read(6))
        if marker != b"\xff\xff":
            raise ValueError("Missing Android whole-file signature marker (0xFFFF) in ZIP EOCD")
        if comment_size < 6 or sig_start_from_end < 6 or sig_start_from_end > comment_size:
            raise ValueError(
                f"Invalid Android ZIP signature footer: sig_start={sig_start_from_end} comment={comment_size}"
            )
        eocd_len = comment_size + 22
        if eocd_len > total_size:
            raise ValueError("EOCD exceeds file size")
        eocd_offset = total_size - eocd_len
        f.seek(eocd_offset)
        eocd = f.read(eocd_len)
        if eocd[:4] != b"PK\x05\x06":
            raise ValueError("Missing PK\\x05\\x06 EOCD signature")
        if b"PK\x05\x06" in eocd[4:]:
            raise ValueError("Forbidden nested PK\\x05\\x06 EOCD marker inside ZIP comment")
        eocd_comment_len = struct.unpack_from("<H", eocd, 20)[0]
        if eocd_comment_len != comment_size:
            raise ValueError(f"EOCD comment length mismatch: header={eocd_comment_len} footer={comment_size}")
        cd_size, cd_offset = struct.unpack_from("<II", eocd, 12)
        if cd_offset + cd_size != eocd_offset:
            raise ValueError(
                f"Central directory end {cd_offset + cd_size} does not match EOCD offset {eocd_offset}"
            )
        der_sig = eocd[len(eocd) - sig_start_from_end : -6]
        signed_len = total_size - comment_size - 2
    return der_sig, signed_len, eocd_offset


def _verify_all_zip_members_within_signed_region(ota_zip: Path, signed_len: int) -> None:
    """Confirm every ZIP member's local header and compressed payload end strictly before signed_len."""
    with zipfile.ZipFile(ota_zip) as zf, ota_zip.open("rb") as raw_f:
        for zi in zf.infolist():
            if zi.header_offset < 0 or zi.header_offset + 30 > signed_len:
                raise ValueError(f"ZIP member {zi.filename!r} header outside signed region")
            raw_f.seek(zi.header_offset)
            lh = raw_f.read(30)
            if lh[:4] != b"PK\x03\x04":
                raise ValueError(f"Invalid local header magic for {zi.filename!r}")
            nlen, elen = struct.unpack_from("<HH", lh, 26)
            data_end = zi.header_offset + 30 + nlen + elen + zi.compress_size
            if data_end > signed_len:
                raise ValueError(f"ZIP member {zi.filename!r} payload extends past signed_len ({data_end} > {signed_len})")


def verify_ota_zip_authenticity(
    ota_zip: Path,
    *,
    expected_signer_pubkey_sha256: str = HTC_SIGNER_PUBKEY_SHA256,
    expected_zip_sha256: Optional[str] = None,
) -> Dict[str, object]:
    """Authenticate an HTC OTA zip via ZIP EOCD/member bounds, payload_properties hashes, CMS verify, and pinned pubkey."""
    ota_zip = ota_zip.expanduser().resolve()
    if not ota_zip.is_file():
        raise FileNotFoundError(f"Missing OTA zip: {ota_zip}")

    zip_sha = sha256_file(ota_zip)
    if expected_zip_sha256 and zip_sha != expected_zip_sha256:
        raise ValueError(f"OTA zip SHA-256 mismatch: got={zip_sha} want={expected_zip_sha256}")

    # Validate EOCD/comment structure & member bounds BEFORE trusting zipfile parsing.
    der_sig, signed_len, _eocd_off = extract_zip_eocd_cms_signature(ota_zip)
    _verify_all_zip_members_within_signed_region(ota_zip, signed_len)

    with zipfile.ZipFile(ota_zip) as zf:
        bad_member = zf.testzip()
        if bad_member is not None:
            raise ValueError(f"Corrupt ZIP member: {bad_member}")
        props_text = zf.read("payload_properties.txt").decode("utf-8")
        props = dict(ln.split("=", 1) for ln in props_text.splitlines() if "=" in ln)
        meta_size = int(props["METADATA_SIZE"])
        pinfo = zf.getinfo("payload.bin")
        if pinfo.compress_type != 0:
            raise ValueError(f"payload.bin must be STORED (compress_type=0), got {pinfo.compress_type}")

        file_hash = hashlib.sha256()
        meta_hash = hashlib.sha256()
        meta_left = meta_size
        with zf.open("payload.bin") as pf:
            hdr = pf.read(24)
            major, msize, ssize = parse_crau_header(hdr)
            if meta_size != 24 + msize:
                raise ValueError(f"METADATA_SIZE {meta_size} != 24 + manifest_size ({24 + msize})")
            if 24 + msize + ssize > pinfo.file_size:
                raise ValueError("CrAU manifest + signature exceeds payload.bin size")
            file_hash.update(hdr)
            take = min(meta_left, len(hdr))
            meta_hash.update(hdr[:take])
            meta_left -= take
            while chunk := pf.read(4 * 1024 * 1024):
                file_hash.update(chunk)
                if meta_left > 0:
                    take = min(meta_left, len(chunk))
                    meta_hash.update(chunk[:take])
                    meta_left -= take

        if base64.b64encode(file_hash.digest()).decode("ascii") != props["FILE_HASH"]:
            raise ValueError("payload.bin FILE_HASH mismatch against payload_properties.txt")
        if base64.b64encode(meta_hash.digest()).decode("ascii") != props["METADATA_HASH"]:
            raise ValueError("payload.bin METADATA_HASH mismatch against payload_properties.txt")

    with tempfile.TemporaryDirectory(prefix="aosp_ota_verify_") as td:
        tdp = Path(td)
        sig_p = tdp / "sig.der"
        signed_p = tdp / "signed.bin"
        signer_p = tdp / "signer.pem"
        sig_p.write_bytes(der_sig)
        with ota_zip.open("rb") as src, signed_p.open("wb") as dst:
            left = signed_len
            while left > 0:
                buf = src.read(min(left, 4 * 1024 * 1024))
                if not buf:
                    raise EOFError("Truncated OTA zip during CMS verification")
                dst.write(buf)
                left -= len(buf)
        cp = subprocess.run(
            [
                "openssl",
                "cms",
                "-verify",
                "-binary",
                "-inform",
                "DER",
                "-in",
                str(sig_p),
                "-content",
                str(signed_p),
                "-noverify",
                "-signer",
                str(signer_p),
                "-out",
                "/dev/null",
            ],
            capture_output=True,
            check=False,
        )
        if cp.returncode != 0:
            raise ValueError(f"CMS signature verification failed: {cp.stderr.decode(errors='replace')[:400]}")
        pub_pem = subprocess.check_output(["openssl", "x509", "-in", str(signer_p), "-pubkey", "-noout"])
        pub_der = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub_pem)
        signer_sha = hashlib.sha256(pub_der).hexdigest()
        if signer_sha != expected_signer_pubkey_sha256:
            raise ValueError(
                f"OTA signer public key mismatch: got={signer_sha} want={expected_signer_pubkey_sha256}"
            )

    return {
        "file": str(ota_zip),
        "bytes": ota_zip.stat().st_size,
        "sha256": zip_sha,
        "cms_signature_valid": True,
        "signer_pubkey_sha256": signer_sha,
        "payload_major": major,
        "manifest_size": msize,
        "signature_size": ssize,
        "file_hash_matches": True,
        "metadata_hash_matches": True,
    }


def _load_payload_manifest(ota_zip: Path) -> Tuple[int, int, int, Dict[str, Dict[int, List[object]]]]:
    """Return (data_offset_in_zip, payload_end_in_zip, block_size, {partition_name: proto_fields})."""
    with zipfile.ZipFile(ota_zip) as zf:
        zi = zf.getinfo("payload.bin")
        if zi.compress_type != 0:
            raise ValueError("payload.bin must be STORED")
    with ota_zip.open("rb") as f:
        f.seek(zi.header_offset + 26)
        nlen, elen = struct.unpack("<HH", f.read(4))
        payload_off = zi.header_offset + 30 + nlen + elen
        payload_end = payload_off + zi.file_size
        f.seek(payload_off)
        hdr = f.read(24)
        _, msize, ssize = parse_crau_header(hdr)
        if 24 + msize + ssize > zi.file_size:
            raise ValueError("CrAU header lengths exceed payload.bin size")
        manifest_raw = f.read(msize)
        if len(manifest_raw) != msize:
            raise ValueError("Truncated CrAU manifest")
    manifest = parse_proto_fields(manifest_raw)
    block_size = int(manifest[3][0]) if manifest[3] else EXPECTED_BLOCK_SIZE
    if block_size != EXPECTED_BLOCK_SIZE:
        raise ValueError(f"Unsupported OTA block_size: {block_size}")
    parts: Dict[str, Dict[int, List[object]]] = {}
    for p_raw in manifest[13]:
        pf = parse_proto_fields(p_raw)  # type: ignore[arg-type]
        name = bytes(pf[1][0]).decode("utf-8")  # type: ignore[arg-type]
        if name in parts:
            raise ValueError(f"Duplicate partition {name!r} in CrAU manifest")
        parts[name] = pf
    data_off = payload_off + 24 + msize + ssize
    return data_off, payload_end, block_size, parts


def _bounded_decompress(decompressor, data: bytes, max_bytes: int, label: str) -> bytes:
    """Decompress with an explicit output-byte ceiling to block decompression bombs."""
    out = decompressor.decompress(data, max_length=max_bytes + 1)
    if len(out) > max_bytes or not getattr(decompressor, "eof", True):
        raise ValueError(f"{label}: decompressed output exceeds expected destination extent ({max_bytes} B)")
    return out


def _read_source_extents(src_fp, extents: Sequence[bytes], block_size: int) -> bytes:
    chunks: List[bytes] = []
    for raw_ext in extents:
        off, size = parse_extent(raw_ext, block_size)
        src_fp.seek(off)
        data = src_fp.read(size)
        if len(data) != size:
            raise EOFError(f"Short read on source partition at off={off} size={size}")
        chunks.append(data)
    return b"".join(chunks)


def _load_avbtool_module(avbtool_py: Path):
    spec = importlib.util.spec_from_file_location("aosp_avbtool", str(avbtool_py))
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load avbtool module from {avbtool_py}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def reconstruct_partitions_from_ota(
    *,
    ota_zip: Path,
    source_dir: Path,
    out_dir: Path,
    partitions: Sequence[str],
    patch_bin: Optional[Path] = None,
    fec_bin: Optional[Path] = None,
    avbtool_py: Optional[Path] = None,
    verify_auth: bool = True,
    expected_zip_sha256: Optional[str] = None,
) -> Dict[str, object]:
    """Reconstruct and cryptographically verify allowlisted OS partitions from an HTC CrAU v2 OTA."""
    wanted = validate_requested_partitions(partitions)
    ota_zip = ota_zip.expanduser().resolve()
    source_dir = source_dir.expanduser().resolve()
    out_dir = out_dir.expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    auth_report = (
        verify_ota_zip_authenticity(ota_zip, expected_zip_sha256=expected_zip_sha256)
        if verify_auth
        else {"skipped": True}
    )
    data_off, payload_end, block_size, part_map = _load_payload_manifest(ota_zip)
    avb_mod = _load_avbtool_module(avbtool_py) if avbtool_py else None

    results: List[Dict[str, object]] = []
    with tempfile.TemporaryDirectory(prefix="aosp_ota_patch_") as td:
        tmp = Path(td)
        for name in wanted:
            if name not in part_map:
                raise KeyError(f"Partition {name!r} not present in OTA manifest")
            pf = part_map[name]
            new_info = parse_proto_fields(pf[7][0])  # type: ignore[arg-type]
            new_size = int(new_info[1][0])  # type: ignore[arg-type]
            new_hash_hex = bytes(new_info[2][0]).hex()  # type: ignore[arg-type]

            old_info = parse_proto_fields(pf[6][0]) if pf[6] else None  # type: ignore[arg-type]
            src_path: Optional[Path] = None
            if old_info is not None:
                old_size = int(old_info[1][0])  # type: ignore[arg-type]
                old_hash_hex = bytes(old_info[2][0]).hex()  # type: ignore[arg-type]
                for cand in (
                    source_dir / f"{name}.img",
                    source_dir / f"{name}_a.img",
                    source_dir / f"{name}_b.img",
                    source_dir / f"source-{name}.img",
                ):
                    if cand.is_file():
                        src_path = cand
                        break
                if src_path is None:
                    raise FileNotFoundError(f"Missing source image for delta partition {name!r} in {source_dir}")
                if src_path.stat().st_size != old_size:
                    raise ValueError(
                        f"Source size mismatch for {name}: got={src_path.stat().st_size} want={old_size}"
                    )
                got_old_hash = sha256_file(src_path)
                if got_old_hash != old_hash_hex:
                    raise ValueError(f"Source SHA-256 mismatch for {name}: got={got_old_hash} want={old_hash_hex}")

            dst = out_dir / f"{name}.img"
            if dst.is_file() and dst.stat().st_size == new_size and sha256_file(dst) == new_hash_hex:
                results.append({"partition": name, "bytes": new_size, "sha256": new_hash_hex, "cached": True})
                continue

            if shutil.disk_usage(out_dir).free < new_size + 512 * 1024 * 1024:
                raise RuntimeError(f"Insufficient free disk space to reconstruct {name} ({new_size} bytes)")

            start_t = time.monotonic()
            op_counts: collections.Counter = collections.Counter()
            partial = out_dir / f".{name}.img.partial"
            src_ctx = src_path.open("rb") if src_path is not None else None
            try:
                with ota_zip.open("rb") as payload_fp, partial.open("w+b") as target_fp:
                    target_fp.truncate(new_size)
                    for idx, raw_op in enumerate(pf[8]):
                        op = parse_proto_fields(raw_op)  # type: ignore[arg-type]
                        typ = int(op[1][0])  # type: ignore[arg-type]
                        op_counts[typ] += 1
                        dst_extents = [parse_extent(raw_ext, block_size) for raw_ext in op[6]]  # type: ignore[arg-type]
                        dst_total = sum(sz for _, sz in dst_extents)
                        data = b""
                        if op[3] and int(op[3][0]):  # type: ignore[arg-type]
                            dlen = int(op[3][0])  # type: ignore[arg-type]
                            doff = int(op[2][0]) if op[2] else 0  # type: ignore[arg-type]
                            if data_off + doff + dlen > payload_end:
                                raise ValueError(f"{name} op {idx}: data slice extends past payload.bin end")
                            if not op[8]:
                                raise ValueError(f"{name} op {idx}: missing required data_sha256_hash")
                            payload_fp.seek(data_off + doff)
                            data = payload_fp.read(dlen)
                            if len(data) != dlen:
                                raise EOFError(f"{name} op {idx}: short read on patch data")
                            if hashlib.sha256(data).digest() != bytes(op[8][0]):  # type: ignore[arg-type]
                                raise ValueError(f"{name} op {idx}: patch data SHA-256 mismatch")

                        if typ == OP_REPLACE:
                            pass
                        elif typ == OP_REPLACE_BZ:
                            data = _bounded_decompress(bz2.BZ2Decompressor(), data, dst_total, f"{name} op {idx} bz2")
                        elif typ == OP_REPLACE_XZ:
                            data = _bounded_decompress(lzma.LZMADecompressor(), data, dst_total, f"{name} op {idx} xz")
                        elif typ in (OP_SOURCE_COPY, OP_SOURCE_BSDIFF, OP_PUFFDIFF, OP_BROTLI_BSDIFF):
                            if src_ctx is None:
                                raise ValueError(f"{name} op {idx}: source op requires source image")
                            old_bytes = _read_source_extents(src_ctx, op[4], block_size)  # type: ignore[arg-type]
                            if op[9] and hashlib.sha256(old_bytes).digest() != bytes(op[9][0]):  # type: ignore[arg-type]
                                raise ValueError(f"{name} op {idx}: source extent SHA-256 mismatch")
                            if typ == OP_SOURCE_COPY:
                                data = old_bytes
                            else:
                                if patch_bin is None or not patch_bin.is_file():
                                    raise FileNotFoundError(
                                        f"{name} op {idx} (type={typ}) requires --patch-bin (aosp-delta-patch)"
                                    )
                                if op[5]:
                                    old_bytes = old_bytes[: int(op[5][0])]  # type: ignore[arg-type]
                                old_p = tmp / "old.bin"
                                patch_p = tmp / "patch.bin"
                                new_p = tmp / "new.bin"
                                old_p.write_bytes(old_bytes)
                                patch_p.write_bytes(data)
                                if new_p.exists():
                                    new_p.unlink()
                                mode = "puff" if typ == OP_PUFFDIFF else "bsdiff"
                                r = subprocess.run(
                                    [str(patch_bin), mode, str(old_p), str(patch_p), str(new_p)],
                                    capture_output=True,
                                    timeout=120,
                                    check=False,
                                )
                                if r.returncode != 0:
                                    raise RuntimeError(
                                        f"{name} op {idx} ({mode}) failed: {r.stderr.decode(errors='replace')[:400]}"
                                    )
                                data = new_p.read_bytes()
                        elif typ in (OP_ZERO, OP_DISCARD):
                            pass
                        else:
                            raise ValueError(f"{name} op {idx}: unsupported CrAU op type {typ}")

                        pos = 0
                        for raw_ext in op[6]:  # type: ignore[arg-type]
                            off, sz = parse_extent(raw_ext, block_size)  # type: ignore[arg-type]
                            if off + sz > new_size:
                                raise ValueError(f"{name} op {idx}: dst extent out of bounds")
                            if typ not in (OP_ZERO, OP_DISCARD):
                                chunk = data[pos : pos + sz]
                                if len(chunk) != sz:
                                    raise ValueError(f"{name} op {idx}: output length mismatch")
                                target_fp.seek(off)
                                target_fp.write(chunk)
                                pos += sz
                        if typ not in (OP_ZERO, OP_DISCARD) and pos != len(data):
                            raise ValueError(f"{name} op {idx}: trailing unused output ({len(data) - pos} B)")

                    target_fp.flush()
                    if pf[10] and pf[11]:
                        if avb_mod is None:
                            raise FileNotFoundError(f"{name}: hash tree regeneration requires --avbtool-py")
                        doff, dsize = parse_extent(pf[10][0], block_size)  # type: ignore[arg-type]
                        toff, tsize = parse_extent(pf[11][0], block_size)  # type: ignore[arg-type]
                        if doff != 0:
                            raise ValueError(f"{name}: non-zero hash_tree_data_extent offset {doff}")
                        alg = bytes(pf[12][0]).decode("ascii")  # type: ignore[arg-type]
                        salt = bytes(pf[13][0])  # type: ignore[arg-type]
                        dig_len = hashlib.new(alg).digest_size
                        padded = 1 << (dig_len - 1).bit_length()
                        offsets, calc_size = avb_mod.calc_hash_level_offsets(dsize, block_size, padded)
                        if calc_size != tsize:
                            raise ValueError(f"{name}: hash tree size mismatch ({calc_size} != {tsize})")
                        _, tree = avb_mod.generate_hash_tree(
                            target_fp, dsize, block_size, alg, salt, padded - dig_len, offsets, calc_size
                        )
                        target_fp.seek(toff)
                        target_fp.write(tree)
                        target_fp.flush()

                if pf[14] and pf[15]:
                    roots = int(pf[16][0]) if (pf[16] and int(pf[16][0])) else 2  # type: ignore[arg-type]
                    if fec_bin is None or not fec_bin.is_file():
                        raise FileNotFoundError(f"{name}: Reed-Solomon FEC regeneration requires --fec-bin")
                    doff, dsize = parse_extent(pf[14][0], block_size)  # type: ignore[arg-type]
                    foff, fsize = parse_extent(pf[15][0], block_size)  # type: ignore[arg-type]
                    if doff + dsize > new_size or foff + fsize > new_size:
                        raise ValueError(f"{name}: FEC extent exceeds partition size {new_size}")
                    if doff < foff + fsize and foff < doff + dsize:
                        raise ValueError(f"{name}: FEC data and parity extents overlap")
                    subprocess.run(
                        [str(fec_bin), str(partial), str(doff), str(dsize), str(foff), str(fsize), str(roots)],
                        check=True,
                        timeout=300,
                    )

                final_hash = sha256_file(partial)
                if final_hash != new_hash_hex:
                    raise ValueError(
                        f"{name}: TARGET SHA-256 MISMATCH got={final_hash} want={new_hash_hex}"
                    )
                partial.rename(dst)
            finally:
                if src_ctx is not None:
                    src_ctx.close()
                if partial.exists():
                    partial.unlink()

            results.append(
                {
                    "partition": name,
                    "bytes": dst.stat().st_size,
                    "sha256": final_hash,
                    "hash_matches": True,
                    "operations": len(pf[8]),
                    "operation_types": {str(k): v for k, v in sorted(op_counts.items())},
                    "verity_regenerated": bool(pf[10] and pf[11]),
                    "fec_regenerated": bool(pf[14] and pf[15] and pf[16]),
                    "seconds": round(time.monotonic() - start_t, 2),
                }
            )

    report = {
        "extractor": "extract_vive_965.py",
        "authentication": auth_report,
        "partitions": results,
    }
    (out_dir / "reconstruction_manifest.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def download_official_ota(url: str, dst: Path, expected_sha256: str) -> Path:
    """Download, SHA-256 verify, and CMS-authenticate an official HTC OTA zip before atomic rename."""
    dst = dst.expanduser().resolve()
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.is_file():
        verify_ota_zip_authenticity(dst, expected_zip_sha256=expected_sha256)
        return dst
    part = dst.with_suffix(dst.suffix + ".partial")
    try:
        with urllib.request.urlopen(url, timeout=60) as resp, part.open("wb") as out:
            shutil.copyfileobj(resp, out, 4 * 1024 * 1024)
        verify_ota_zip_authenticity(part, expected_zip_sha256=expected_sha256)
        part.rename(dst)
    finally:
        if part.exists():
            part.unlink()
    return dst


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    insp = sub.add_parser("inspect", help="Verify HTC OTA signature & list allowlisted OS partitions")
    insp.add_argument("--ota", type=Path, required=True, help="Local HTC OTA zip")
    insp.add_argument("--expected-sha256", help="Optional expected outer zip SHA-256")

    dl = sub.add_parser("download", help="Download official signed HTC OTA zip(s) from HTC CDN")
    dl.add_argument("--which", choices=("508-to-738", "738-to-965", "both"), required=True)
    dl.add_argument("--out-dir", type=Path, required=True)

    rec = sub.add_parser("reconstruct", help="Offline reconstruct allowlisted OS partitions from signed OTA")
    rec.add_argument("--ota", type=Path, required=True, help="Signed HTC OTA zip")
    rec.add_argument("--source-dir", type=Path, required=True, help="Directory with source partition .img files")
    rec.add_argument("--out-dir", type=Path, required=True, help="Output directory for verified reconstructed .img files")
    rec.add_argument(
        "--partitions",
        nargs="+",
        default=sorted(ALLOWED_PARTITIONS),
        help=f"Subset of allowed OS partitions ({', '.join(sorted(ALLOWED_PARTITIONS))})",
    )
    rec.add_argument("--patch-bin", type=Path, help="Path to aosp-delta-patch (bsdiff/puffin wrapper)")
    rec.add_argument("--fec-bin", type=Path, help="Path to aosp-fec-encode (Reed-Solomon wrapper)")
    rec.add_argument("--avbtool-py", type=Path, help="Path to AOSP avbtool.py (for Merkle tree regeneration)")
    rec.add_argument("--expected-sha256", help="Optional expected outer zip SHA-256")

    return ap


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "inspect":
        auth = verify_ota_zip_authenticity(args.ota, expected_zip_sha256=args.expected_sha256)
        _, _, block_size, parts = _load_payload_manifest(args.ota)
        summary = {
            "authentication": auth,
            "block_size": block_size,
            "allowed_present": sorted(p for p in parts if p in ALLOWED_PARTITIONS),
            "excluded_other": sorted(p for p in parts if p not in ALLOWED_PARTITIONS),
        }
        print(json.dumps(summary, indent=2))
        return 0
    if args.cmd == "download":
        out: Dict[str, str] = {}
        if args.which in ("508-to-738", "both"):
            p = download_official_ota(
                HTC_OTA_508_TO_738_URL,
                args.out_dir / Path(HTC_OTA_508_TO_738_URL).name,
                expected_sha256=HTC_OTA_508_TO_738_SHA256,
            )
            out["508_to_738"] = str(p)
        if args.which in ("738-to-965", "both"):
            p = download_official_ota(
                HTC_OTA_738_TO_965_URL,
                args.out_dir / Path(HTC_OTA_738_TO_965_URL).name,
                expected_sha256=HTC_OTA_738_TO_965_SHA256,
            )
            out["738_to_965"] = str(p)
        print(json.dumps(out, indent=2))
        return 0
    if args.cmd == "reconstruct":
        rep = reconstruct_partitions_from_ota(
            ota_zip=args.ota,
            source_dir=args.source_dir,
            out_dir=args.out_dir,
            partitions=args.partitions,
            patch_bin=args.patch_bin,
            fec_bin=args.fec_bin,
            avbtool_py=args.avbtool_py,
            expected_zip_sha256=args.expected_sha256,
        )
        print(json.dumps(rep, indent=2))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
