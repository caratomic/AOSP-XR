#!/usr/bin/env python3
"""Offline slot-agnostic AOSP-XR Stage-C Linux partition baker & verifier.

Strictly offline — zero device contact, zero hardcoded user paths, zero third-party
binaries committed to Git. Consumes user-supplied official inputs:
  - Google Android XR 14 SDK zip (`xr-preview-arm64-v8a-playstore-34_r04.zip`) or extracted super image
  - Offline-reconstructed HTC VIVE XR Elite 2.0.999.965 partitions (`vendor`, `odm`, `system_ext`, `boot`)
  - Local RSA-4096 AVB key (or generates a fresh per-user RSA-4096 keypair on demand)

Produces and independently verifies (Gate 1 SELinux 30.0, Gate 2 ext4/xattrs,
Gate 3 AVB FEC=2 + vbmeta_system, Gate 6 checkvintf):
  - `com.android.vndk.v30.apex` (4K-aligned, AVB + APK v1/v2/v3 signed)
  - `system.img`, `product.img`, `vendor.img`, `odm.img`, `vbmeta_system.img`
  - Optional SDK ramdisk extracts (`init.stock`, `avb/{q,r,s}-gsi.avbpubkey`) for `build_clean_boot.py`
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import math
import os
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile
import zlib
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

SLOT_GROUP_MAX_SIZE = 6438256640  # qti_dynamic_partitions_{a,b} max bytes
STOCK_VBMETA_SYSTEM_ROLLBACK = 1596585600
PAGE_SIZE = 4096

# Exact 52 strict-neverallow-offending lines (fixed-point converged) in stock .965
# vendor_sepolicy.cil audited offline against API-34 Google XR plat_sepolicy + mapping/30.0.cil.
VENDOR_965_NEVERALLOW_STRIP_LINES = frozenset({
    "(allow bel_loader vendor_debugfs_ipc (file (read open)))",
    "(allow bootanim_30_0 vendor_default_prop_30_0 (file (read getattr map open)))",
    "(allow fsck_30_0 block_device_30_0 (blk_file (ioctl read write getattr lock append map open watch watch_reads)))",
    "(allow hal_vehicle_default hal_can_bus_hwservice_30_0 (hwservice_manager (find)))",
    "(allow init_30_0 rootfs_30_0 (file (setattr execute)))",
    "(allow init_30_0 sysfs_android_usb_30_0 (dir (add_name)))",
    "(allow network_stack_30_0 fs_bpf_30_0 (file (read write)))",
    "(allow platform_app_30_0 vendor_default_prop_30_0 (file (read getattr map open)))",
    "(allow platform_app_30_0 vendor_firmware_file (file (ioctl read getattr lock map open watch watch_reads)))",
    "(allow shell_30_0 rootfs_30_0 (file (ioctl read write getattr lock append map execute open watch watch_reads execute_no_trans entrypoint)))",
    "(allow system_app_30_0 adsprpcd_file (file (ioctl read getattr lock map open watch watch_reads)))",
    "(allow system_app_30_0 block_device_30_0 (blk_file (ioctl read write getattr lock append map open watch watch_reads)))",
    "(allow system_app_30_0 debugfs_30_0 (file (ioctl read write getattr lock append map open watch watch_reads)))",
    "(allow system_app_30_0 device_30_0 (chr_file (ioctl read write getattr lock append map open watch watch_reads)))",
    "(allow system_app_30_0 input_device_30_0 (chr_file (ioctl read getattr lock map open watch watch_reads)))",
    "(allow system_app_30_0 mnt_vendor_file_30_0 (dir (ioctl read write create getattr setattr lock rename open watch watch_reads add_name remove_name reparent search rmdir)))",
    "(allow system_app_30_0 sysfs_30_0 (file (ioctl read write getattr lock append map open watch watch_reads)))",
    "(allow system_app_30_0 system_app_data_file_30_0 (file (execute execute_no_trans)))",
    "(allow system_app_30_0 system_data_file_30_0 (dir (ioctl read write create getattr setattr lock rename open watch watch_reads add_name remove_name reparent search rmdir)))",
    "(allow system_app_30_0 system_data_file_30_0 (file (ioctl read write create getattr setattr lock append map unlink rename open watch watch_reads)))",
    "(allow system_app_30_0 system_data_root_file_30_0 (dir (ioctl read write create getattr setattr lock rename open watch watch_reads add_name remove_name reparent search rmdir)))",
    "(allow system_app_30_0 vendor_default_prop_30_0 (file (read getattr map open)))",
    "(allow system_app_30_0 vendor_file_30_0 (file (ioctl read getattr lock map execute open watch watch_reads execute_no_trans)))",
    "(allow system_app_30_0 vendor_firmware_file (file (ioctl read getattr lock map open watch watch_reads)))",
    "(allow system_app_30_0 video_device_30_0 (chr_file (ioctl read write getattr lock append map open watch watch_reads)))",
    "(allow untrusted_app_27_30_0 proc_stat_30_0 (file (ioctl read getattr lock map open watch watch_reads)))",
    "(allow untrusted_app_29_30_0 proc_stat_30_0 (file (ioctl read getattr lock map open watch watch_reads)))",
    "(allow untrusted_app_30_0 proc_stat_30_0 (file (ioctl read getattr lock map open watch watch_reads)))",
    "(allow vendor_init_30_0 default_prop_30_0 (file (read getattr map open)))",
    "(allow vendor_init_30_0 exported_system_prop_30_0 (property_service (set)))",
    "(allow vendor_init_30_0 gsi_metadata_file_30_0 (dir (read create getattr search)))",
    "(allow vendor_init_30_0 hrdump_v4_exec (file (entrypoint)))",
    "(allow vendor_init_30_0 hrdump_v4_exec (file (execute_no_trans)))",
    "(allow vendor_init_30_0 vendor_data_file_30_0 (dir (ioctl read write create getattr setattr lock rename open watch watch_reads add_name remove_name reparent search rmdir)))",
    "(allow vendor_init_30_0 vendor_file_30_0 (file (entrypoint)))",
    "(allow vendor_sensors system_data_file_30_0 (dir (ioctl read write create getattr setattr lock rename open watch watch_reads add_name remove_name reparent search rmdir)))",
    "(allow vendor_sensors system_data_file_30_0 (file (ioctl read write create getattr setattr lock append map unlink rename open watch watch_reads)))",
    "(allow vendor_sensors system_data_root_file_30_0 (dir (ioctl read write create getattr setattr lock rename open watch watch_reads add_name remove_name reparent search rmdir)))",
    "(allow vendor_thermal-engine block_device_30_0 (blk_file (getattr open)))",
    "(allow vendor_thermal-engine block_device_30_0 (blk_file (read write open)))",
    "(allow vendor_thermal-engine debug_prop_30_0 (property_service (set)))",
    "(allow vendor_thermal-engine exported_system_radio_prop_30_0 (property_service (set)))",
    "(allow vendor_thermal-engine logcat_exec_30_0 (file (read getattr map execute open execute_no_trans)))",
    "(allow vendor_thermal-engine mirror_data_file_30_0 (dir (getattr search)))",
    "(allow vendor_thermal-engine self (capability (chown dac_override dac_read_search)))",
    "(allow vendor_thermal-engine self (capability (sys_ptrace)))",
    "(allow vendor_thermal-engine system_data_file_30_0 (dir (read write create getattr setattr open add_name remove_name search)))",
    "(allow vendor_thermal-engine system_data_file_30_0 (file (read write create getattr setattr append unlink rename open)))",
    "(allow vendor_thermal-engine system_data_root_file_30_0 (dir (read write create setattr open add_name remove_name)))",
    "(allow vendor_thermal-engine system_file_30_0 (file (read map execute open execute_no_trans)))",
    "(allow vendor_thermal-engine toolbox_exec_30_0 (file (read getattr map execute open execute_no_trans)))",
    "(allow vold_30_0 debugfs_30_0 (filesystem (mount remount unmount)))",
})

# Minimal VIVE XR Stage-C CIL types (API 30) matching vendor_file_contexts.
VIVE_STAGE_C_CIL = """
; === VIVE XR STAGE C (API 30) ===
(type vive_calibration_config_file)
(roletype object_r vive_calibration_config_file)
(typeattributeset vendor_file_type (vive_calibration_config_file))
(typeattributeset file_type (vive_calibration_config_file))

(type vive_htc_mfg_calib_file)
(roletype object_r vive_htc_mfg_calib_file)
(typeattributeset file_type (vive_htc_mfg_calib_file))

(type vive_ipd_driver_device)
(roletype object_r vive_ipd_driver_device)
(typeattributeset dev_type (vive_ipd_driver_device))
"""

# Dangerous partition / peripheral flasher rc files hard-stripped from .965 vendor.
STRIP_VENDOR_RC_FILES = (
    "/etc/init/vendor_flash_recovery.rc",
    "/etc/init/update_manager.rc",
    "/etc/init/p_update.rc",
)

# Exact 4 pure-AOSP .965 VINTF fragments kept in /vendor/etc/vintf/manifest/.
KEEP_VENDOR_VINTF_FRAGMENTS = frozenset({
    "android.hardware.health@2.1.xml",
    "android.hardware.sensors@2.0-multihal.xml",
    "android.hardware.wifi@1.0-service.xml",
    "power.xml",
})

# Optional legacy Keymaster 3 support libraries (present in VNDK 29) if staging KM3 compat.
SOFT_KM3_SUPPORT_LIBS = (
    "libkeymaster_messages.so",
    "libkeymaster_portable.so",
    "libpuresoftkeymasterdevice.so",
)

# Curated Stage-C /vendor/etc/vintf/manifest.xml matching active services (API 30 / level 5).
STAGE_C_VENDOR_MANIFEST_XML = """<manifest version="2.0" type="device" target-level="5">
    <hal format="hidl">
        <name>android.hardware.audio</name>
        <transport>hwbinder</transport>
        <version>6.0</version>
        <interface>
            <name>IDevicesFactory</name>
            <instance>default</instance>
        </interface>
        <fqname>@6.0::IDevicesFactory/default</fqname>
    </hal>
    <hal format="hidl">
        <name>android.hardware.audio.effect</name>
        <transport>hwbinder</transport>
        <version>6.0</version>
        <interface>
            <name>IEffectsFactory</name>
            <instance>default</instance>
        </interface>
        <fqname>@6.0::IEffectsFactory/default</fqname>
    </hal>
    <hal format="hidl">
        <name>android.hardware.graphics.allocator</name>
        <transport>hwbinder</transport>
        <version>3.0</version>
        <interface>
            <name>IAllocator</name>
            <instance>default</instance>
        </interface>
        <fqname>@3.0::IAllocator/default</fqname>
    </hal>
    <hal format="hidl">
        <name>vendor.qti.hardware.display.allocator</name>
        <transport>hwbinder</transport>
        <version>3.0</version>
        <interface>
            <name>IQtiAllocator</name>
            <instance>default</instance>
        </interface>
        <fqname>@3.0::IQtiAllocator/default</fqname>
    </hal>
    <hal format="hidl">
        <name>android.hardware.graphics.composer</name>
        <transport>hwbinder</transport>
        <version>2.3</version>
        <interface>
            <name>IComposer</name>
            <instance>default</instance>
        </interface>
        <fqname>@2.3::IComposer/default</fqname>
    </hal>
    <hal format="hidl">
        <name>vendor.qti.hardware.display.composer</name>
        <transport>hwbinder</transport>
        <version>2.1</version>
        <interface>
            <name>IQtiComposer</name>
            <instance>default</instance>
        </interface>
        <fqname>@2.1::IQtiComposer/default</fqname>
    </hal>
    <hal format="hidl">
        <name>vendor.display.config</name>
        <transport>hwbinder</transport>
        <version>2.0</version>
        <interface>
            <name>IDisplayConfig</name>
            <instance>default</instance>
        </interface>
        <fqname>@2.0::IDisplayConfig/default</fqname>
    </hal>
    <hal format="hidl">
        <name>vendor.display.color</name>
        <transport>hwbinder</transport>
        <version>1.8</version>
        <interface>
            <name>IDisplayColor</name>
            <instance>default</instance>
        </interface>
        <fqname>@1.8::IDisplayColor/default</fqname>
    </hal>
    <hal format="hidl">
        <name>vendor.display.postproc</name>
        <transport>hwbinder</transport>
        <version>1.0</version>
        <interface>
            <name>IDisplayPostproc</name>
            <instance>default</instance>
        </interface>
        <fqname>@1.0::IDisplayPostproc/default</fqname>
    </hal>
    <hal format="hidl">
        <name>android.hardware.graphics.mapper</name>
        <transport arch="32+64">passthrough</transport>
        <version>3.0</version>
        <interface>
            <name>IMapper</name>
            <instance>default</instance>
        </interface>
        <fqname>@3.0::IMapper/default</fqname>
    </hal>
    <hal format="hidl">
        <name>vendor.qti.hardware.display.mapper</name>
        <transport arch="32+64">passthrough</transport>
        <version>3.0</version>
        <interface>
            <name>IQtiMapper</name>
            <instance>default</instance>
        </interface>
        <fqname>@3.0::IQtiMapper/default</fqname>
    </hal>
    <hal format="hidl">
        <name>android.hardware.keymaster</name>
        <transport>hwbinder</transport>
        <version>3.0</version>
        <interface>
            <name>IKeymasterDevice</name>
            <instance>default</instance>
        </interface>
        <fqname>@3.0::IKeymasterDevice/default</fqname>
    </hal>
    <hal format="hidl">
        <name>android.hardware.bluetooth</name>
        <transport>hwbinder</transport>
        <version>1.0</version>
        <interface>
            <name>IBluetoothHci</name>
            <instance>default</instance>
        </interface>
        <fqname>@1.0::IBluetoothHci/default</fqname>
    </hal>
    <hal format="hidl">
        <name>android.hardware.wifi.supplicant</name>
        <transport>hwbinder</transport>
        <version>1.3</version>
        <interface>
            <name>ISupplicant</name>
            <instance>default</instance>
        </interface>
        <fqname>@1.3::ISupplicant/default</fqname>
    </hal>
    <hal format="hidl">
        <name>vendor.qti.hardware.wifi.supplicant</name>
        <transport>hwbinder</transport>
        <version>2.2</version>
        <interface>
            <name>ISupplicantVendor</name>
            <instance>default</instance>
        </interface>
        <fqname>@2.2::ISupplicantVendor/default</fqname>
    </hal>
    <hal format="hidl">
        <name>android.hardware.camera.provider</name>
        <transport>hwbinder</transport>
        <version>2.4</version>
        <interface>
            <name>ICameraProvider</name>
            <instance>legacy/0</instance>
        </interface>
        <fqname>@2.4::ICameraProvider/legacy/0</fqname>
    </hal>
    <hal format="hidl">
        <name>vendor.qti.hardware.camera.postproc</name>
        <transport>hwbinder</transport>
        <version>1.0</version>
        <interface>
            <name>IPostProcService</name>
            <instance>camerapostprocservice</instance>
        </interface>
        <fqname>@1.0::IPostProcService/camerapostprocservice</fqname>
    </hal>
    <sepolicy>
        <version>30.0</version>
    </sepolicy>
    <kernel target-level="5"/>
</manifest>
"""

STAGE_C_DEVICE_FCM_QTI_HALS_XML = """    <hal format="hidl" optional="true">
        <name>vendor.qti.hardware.display.allocator</name>
        <version>3.0</version>
        <interface>
            <name>IQtiAllocator</name>
            <instance>default</instance>
        </interface>
    </hal>
    <hal format="hidl" optional="true">
        <name>vendor.qti.hardware.display.composer</name>
        <version>2.1</version>
        <interface>
            <name>IQtiComposer</name>
            <instance>default</instance>
        </interface>
    </hal>
    <hal format="hidl" optional="true">
        <name>vendor.display.config</name>
        <version>2.0</version>
        <interface>
            <name>IDisplayConfig</name>
            <instance>default</instance>
        </interface>
    </hal>
    <hal format="hidl" optional="true">
        <name>vendor.display.color</name>
        <version>1.8</version>
        <interface>
            <name>IDisplayColor</name>
            <instance>default</instance>
        </interface>
    </hal>
    <hal format="hidl" optional="true">
        <name>vendor.display.postproc</name>
        <version>1.0</version>
        <interface>
            <name>IDisplayPostproc</name>
            <instance>default</instance>
        </interface>
    </hal>
    <hal format="hidl" optional="true">
        <name>vendor.qti.hardware.display.mapper</name>
        <version>3.0</version>
        <interface>
            <name>IQtiMapper</name>
            <instance>default</instance>
        </interface>
    </hal>
    <hal format="hidl" optional="true">
        <name>vendor.qti.hardware.wifi.supplicant</name>
        <version>2.2</version>
        <interface>
            <name>ISupplicantVendor</name>
            <instance>default</instance>
        </interface>
    </hal>
    <hal format="hidl" optional="true">
        <name>vendor.qti.hardware.camera.postproc</name>
        <version>1.0</version>
        <interface>
            <name>IPostProcService</name>
            <instance>camerapostprocservice</instance>
        </interface>
    </hal>
"""

KEEP_VENDOR_APP_DIRS = frozenset({"com.qualcomm.qti.gpudrivers.kona.api30"})
STRIP_VENDOR_OVERLAY_FILES = ("/overlay/openxr_runtime_rro.apk",)

AVB_PARTITION_PROPS: Dict[str, List[Tuple[str, str]]] = {
    "system": [
        ("com.android.build.system.os_version", "14"),
        ("com.android.build.system.security_patch", "2023-10-05"),
    ],
    "product": [
        ("com.android.build.product.os_version", "14"),
        ("com.android.build.product.security_patch", "2023-10-05"),
    ],
    "vendor": [
        ("com.android.build.vendor.os_version", "11"),
        ("com.android.build.vendor.security_patch", "2023-08-01"),
    ],
    "odm": [
        ("com.android.build.odm.os_version", "11"),
    ],
}


def build_tool_env(hosttools_dirs: Sequence[Path]) -> Dict[str, str]:
    env = os.environ.copy()
    prefix = [str(p.resolve()) for p in hosttools_dirs]
    default_sys = ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
    cur = env.get("PATH", "")
    parts = prefix + [d for d in default_sys if d not in prefix]
    if cur:
        parts.append(cur)
    env["PATH"] = ":".join(parts)
    return env


def run(
    cmd: List[str],
    *,
    env: Dict[str, str],
    check: bool = True,
    input_bytes: Optional[bytes] = None,
) -> subprocess.CompletedProcess:
    cp = subprocess.run(
        cmd,
        env=env,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if check and cp.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={cp.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{cp.stdout.decode(errors='replace')[:1500]}\n"
            f"STDERR:\n{cp.stderr.decode(errors='replace')[:1500]}"
        )
    return cp


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _git_provenance(repo_root: Path) -> Tuple[str, bool]:
    try:
        commit = subprocess.check_output(["git", "-C", str(repo_root), "rev-parse", "HEAD"], text=True).strip()
        dirty = bool(subprocess.check_output(["git", "-C", str(repo_root), "status", "--porcelain"], text=True).strip())
        return commit, dirty
    except Exception:
        return "unknown", True


def parse_property_context_keys(text: str) -> set[str]:
    keys: set[str] = set()
    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        keys.add(s.split()[0])
    return keys


def remediate_vendor_sepolicy_cil(orig_cil: str) -> Tuple[str, int]:
    """Strip exact 52 strict-neverallow lines from .965 vendor_sepolicy.cil and append VIVE_STAGE_C_CIL."""
    kept: List[str] = []
    stripped_found: set[str] = set()
    stripped_count = 0
    for ln in orig_cil.splitlines():
        if ln in VENDOR_965_NEVERALLOW_STRIP_LINES:
            stripped_found.add(ln)
            stripped_count += 1
        else:
            kept.append(ln)
    missing = VENDOR_965_NEVERALLOW_STRIP_LINES - stripped_found
    if missing:
        raise ValueError(f"Expected strip lines missing from .965 vendor_sepolicy.cil: {sorted(missing)[:5]}")
    if stripped_count != 52:
        raise ValueError(f"Expected exact 52 stripped lines, got {stripped_count}")
    return "\n".join(kept) + "\n" + VIVE_STAGE_C_CIL, stripped_count


def patch_plat_file_contexts(orig_fc: str) -> str:
    return (
        orig_fc
        + "\n# AOSP-XR Stage-C consolidated system_ext dual-path file_contexts\n"
        + "/system_ext u:object_r:system_file:s0\n"
        + "/(system_ext|system/system_ext)/apex(/.*)? u:object_r:system_file:s0\n"
        + "/(system_ext|system/system_ext)/etc/public\\.libraries-vive-wave\\.txt u:object_r:system_file:s0\n"
        + "/(system_ext|system/system_ext)/lib64(/.*)? u:object_r:system_lib_file:s0\n"
    )


def patch_vendor_file_contexts(orig_fc: str) -> str:
    return (
        orig_fc
        + "\n# VIVE XR Stage-C vendor file_contexts additions\n"
        + "/vendor/etc/opx/opx_manifest_vive_calibration_client\\.json u:object_r:vive_calibration_config_file:s0\n"
        + "/mnt/vendor/mfg/Final_calib_data\\.json u:object_r:vive_htc_mfg_calib_file:s0\n"
        + "/dev/ipd_driver u:object_r:vive_ipd_driver_device:s0\n"
    )


def patch_vendor_default_prop(orig_txt: str) -> str:
    if "ro.vndk.version=30" not in orig_txt:
        raise ValueError("Expected ro.vndk.version=30 in vendor /default.prop")
    if orig_txt.count("ro.zygote=zygote64_32") != 1:
        raise ValueError("Expected exact 1 ro.zygote=zygote64_32 in vendor /default.prop")
    out = (
        orig_txt
        .replace("ro.zygote=zygote64_32", "ro.zygote=zygote64", 1)
        .replace("ro.surface_flinger.has_wide_color_display=true", "ro.surface_flinger.has_wide_color_display=false")
        .replace("ro.surface_flinger.has_HDR_display=true", "ro.surface_flinger.has_HDR_display=false")
        .replace("ro.surface_flinger.use_color_management=true", "ro.surface_flinger.use_color_management=false")
        .replace("ro.surface_flinger.protected_contents=true", "ro.surface_flinger.protected_contents=false")
    )
    if "ro.apex.updatable=" not in out:
        out = out.rstrip("\n") + "\nro.apex.updatable=true\n"
    return out


def patch_64bit_abilist_prop(orig_txt: str, prefix: str) -> str:
    old = f"ro.{prefix}.product.cpu.abilist=arm64-v8a,armeabi-v7a,armeabi"
    if old not in orig_txt:
        raise ValueError(f"Missing expected {old} in {prefix} build.prop")
    return (
        orig_txt
        .replace(old, f"ro.{prefix}.product.cpu.abilist=arm64-v8a", 1)
        .replace(f"ro.{prefix}.product.cpu.abilist32=armeabi-v7a,armeabi", f"ro.{prefix}.product.cpu.abilist32=", 1)
    )


def patch_mixer_paths_stereo_safe(orig_xml: str) -> str:
    anchor = '    <path name="speaker-safe">\n        <path name="speaker-mono"/>\n    </path>'
    repl = '    <path name="speaker-safe">\n        <path name="speaker"/>\n    </path>'
    if orig_xml.count(anchor) != 1:
        raise ValueError("Expected exact 1 speaker-safe mono anchor in .965 mixer_paths_vive.xml")
    return orig_xml.replace(anchor, repl, 1)


def patch_cgroups_optional_freezer(orig_json: str) -> str:
    obj = json.loads(orig_json)
    for ctrl in obj.get("Cgroups2", {}).get("Controllers", []):
        if ctrl.get("Controller") == "freezer":
            ctrl["Optional"] = True
    return json.dumps(obj, indent=2) + "\n"


def patch_device_fcm_qti_hals(orig_xml: str) -> str:
    if "</compatibility-matrix>" not in orig_xml:
        raise ValueError("Missing </compatibility-matrix> closing tag")
    return orig_xml.replace("</compatibility-matrix>", STAGE_C_DEVICE_FCM_QTI_HALS_XML + "</compatibility-matrix>", 1)


def audit_strict_secilc_output(rc: int, stderr_text: str) -> Dict[str, object]:
    """Verify strict secilc neverallow output contains zero vendor/VIVE-authored allow violations."""
    if rc not in (0, 255):
        raise RuntimeError(f"Unexpected strict secilc rc={rc}: {stderr_text[:500]}")
    by_allow_file: Dict[str, int] = {}
    by_neverallow_file: Dict[str, int] = {}
    blocks: List[str] = []
    if rc == 0:
        if stderr_text.strip():
            raise RuntimeError(f"Unexpected diagnostics on strict secilc rc=0: {stderr_text[:300]}")
    else:
        trailer = "Failed to generate binary\nFailed to build policydb"
        body_s = stderr_text.strip()
        if not body_s.endswith(trailer):
            raise RuntimeError(f"Malformed strict secilc stderr trailer: {body_s[-200:]}")
        core = body_s[: -len(trailer)].strip()
        blocks = [b.strip() for b in re.split(r"\n\s*\n", core) if b.strip()]
        if not blocks:
            raise RuntimeError("strict secilc rc=255 parsed zero neverallow blocks")
        reviewed_allow = frozenset({"00_plat.cil", "04_plat_pub.cil"})
        reviewed_na = frozenset({"00_plat.cil", "04_plat_pub.cil", "vendor_sepolicy_stage_c.cil"})
        for b in blocks:
            m_na = re.match(r"neverallow check failed at ([^:]+):\d+", b)
            if not m_na:
                raise RuntimeError(f"Unclassified strict secilc block: {b[:160]}")
            src_na = Path(m_na.group(1)).name
            if src_na not in reviewed_na:
                raise RuntimeError(f"Unreviewed neverallow file: {src_na}")
            by_neverallow_file[src_na] = by_neverallow_file.get(src_na, 0) + 1
            allow_matches = re.findall(r"allow at ([^:]+):\d+\n\s*(\([^\n]+)", b)
            if not allow_matches:
                raise RuntimeError(f"Malformed neverallow block without allow clauses: {b[:160]}")
            for allow_path, allow_rule in allow_matches:
                src_allow = Path(allow_path).name
                if src_allow not in reviewed_allow:
                    raise RuntimeError(f"Forbidden/unreviewed allow file {src_allow}: {allow_rule}")
                by_allow_file[src_allow] = by_allow_file.get(src_allow, 0) + 1
                if src_na == "vendor_sepolicy_stage_c.cil":
                    if not (src_allow == "00_plat.cil" and "(allow llkd " in allow_rule and "(process (ptrace))" in allow_rule):
                        raise RuntimeError(
                            f"Vendor-origin neverallow hit by non-llkd allow ({src_allow}: {allow_rule})"
                        )
    vp = by_allow_file.get("vendor_sepolicy_stage_c.cil", 0)
    if vp != 0:
        raise RuntimeError(f"Vendor/VIVE strict neverallow allow-source violations={vp}: {by_allow_file}")
    return {
        "strict_secilc_rc": rc,
        "vendor_allow_violations": vp,
        "cross_version_neverallow_total": len(blocks),
        "by_allow_file": by_allow_file,
        "by_neverallow_file": by_neverallow_file,
    }


def resolve_htc_965_image(htc_dir: Optional[Path], explicit: Optional[Path], name: str) -> Path:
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
    slot_hits = [base / c for c in (f"{name}_a.img", f"{name}_b.img") if (base / c).is_file()]
    if len(slot_hits) > 1:
        raise ValueError(f"Ambiguous slot-suffixed .965 {name} images in {base}: {[p.name for p in slot_hits]}")
    if len(slot_hits) == 1:
        return slot_hits[0]
    raise FileNotFoundError(f"Could not locate .965 {name} image in {base}")


def resolve_tool_on_path(tool_name: str, env: Dict[str, str], *, check_args: Optional[List[str]] = None) -> str:
    """Resolve a working tool strictly following env['PATH'] precedence (--hosttools-dir first)."""
    seen: set[str] = set()
    for d in env.get("PATH", "").split(os.pathsep):
        if not d:
            continue
        cand = str(Path(d) / tool_name)
        if cand in seen or not os.access(cand, os.X_OK) or Path(cand).is_dir():
            continue
        seen.add(cand)
        if check_args is None:
            return cand
        cp = subprocess.run([cand, *check_args], env=env, capture_output=True, check=False)
        if cp.returncode == 0:
            return cand
    raise FileNotFoundError(f"No working {tool_name!r} found on PATH")


def _decompress_lz4_block(src: bytes) -> bytes:
    """Decompress a single raw LZ4 block in pure Python (zero external lz4 dependency)."""
    out = bytearray()
    i = 0
    n = len(src)
    while i < n:
        token = src[i]
        i += 1
        lit_len = token >> 4
        if lit_len == 15:
            while True:
                b = src[i]
                i += 1
                lit_len += b
                if b != 255:
                    break
        out.extend(src[i : i + lit_len])
        i += lit_len
        if i >= n:
            break
        offset = src[i] | (src[i + 1] << 8)
        i += 2
        if offset == 0 or offset > len(out):
            raise ValueError(f"Invalid LZ4 match offset {offset} at out_len={len(out)}")
        match_len = (token & 0x0F) + 4
        if (token & 0x0F) == 15:
            while True:
                b = src[i]
                i += 1
                match_len += b
                if b != 255:
                    break
        start = len(out) - offset
        for k in range(match_len):
            out.append(out[start + k])
    return bytes(out)


def decompress_lz4_legacy(data: bytes) -> bytes:
    """Decompress one or more concatenated LZ4 legacy frames (magic 0x184C2102)."""
    out = bytearray()
    pos = 0
    n = len(data)
    while pos < n:
        if data[pos : pos + 4] != b"\x02\x21\x4c\x18":
            if pos == 0:
                raise ValueError("Not an LZ4 legacy stream")
            break
        pos += 4
        while pos + 4 <= n:
            if data[pos : pos + 4] == b"\x02\x21\x4c\x18":
                break
            blk_sz = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            if blk_sz == 0 or pos + blk_sz > n:
                break
            out.extend(_decompress_lz4_block(data[pos : pos + blk_sz]))
            pos += blk_sz
    return bytes(out)


def extract_sdk_ramdisk_assets(ramdisk_bytes: bytes, out_dir: Path, env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Extract Android 14 first_stage_init (as init.stock) and GSI AVB pubkeys from SDK ramdisk.img (gzip/lz4/raw)."""
    if ramdisk_bytes[:2] == b"\x1f\x8b":
        raw = gzip.decompress(ramdisk_bytes)
    elif ramdisk_bytes[:4] == b"\x02\x21\x4c\x18":
        raw = decompress_lz4_legacy(ramdisk_bytes)
    elif ramdisk_bytes[:4] == b"\x04\x22\x4d\x18":
        cp = subprocess.run(["lz4", "-d", "-c"], input=ramdisk_bytes, env=env, capture_output=True, check=False)
        if cp.returncode != 0:
            raise RuntimeError(f"lz4 decompression of SDK ramdisk failed: {cp.stderr.decode(errors='replace')[:300]}")
        raw = cp.stdout
    else:
        raw = ramdisk_bytes
    at = 0
    wanted = {
        "init": out_dir / "init.stock",
        "avb/q-gsi.avbpubkey": out_dir / "gsi/q-gsi.avbpubkey",
        "avb/r-gsi.avbpubkey": out_dir / "gsi/r-gsi.avbpubkey",
        "avb/s-gsi.avbpubkey": out_dir / "gsi/s-gsi.avbpubkey",
    }
    found: Dict[str, str] = {}
    while at + 110 <= len(raw):
        if raw[at : at + 6] != b"070701":
            break
        fields = [int(raw[at + 6 + i * 8 : at + 14 + i * 8], 16) for i in range(13)]
        size, nlen = fields[6], fields[11]
        name = raw[at + 110 : at + 110 + nlen].rstrip(b"\x00").decode("utf-8", errors="replace").lstrip("./")
        data_off = (at + 110 + nlen + 3) & ~3
        data = raw[data_off : data_off + size]
        at = (data_off + size + 3) & ~3
        if name == "TRAILER!!!":
            break
        if name in wanted and len(data) > 0:
            dst = wanted[name]
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
            found[name] = hashlib.sha256(data).hexdigest()
    if "init" not in found:
        raise ValueError("SDK ramdisk.img missing required 'init' (first_stage_init) entry")
    return found


def run_e2fsck(img: Path, env: Dict[str, str], extra: Optional[List[str]] = None) -> None:
    cp = run(["e2fsck"] + (extra or []) + ["-f", "-y", str(img)], env=env, check=False)
    if cp.returncode not in (0, 1):
        raise RuntimeError(f"e2fsck failed rc={cp.returncode}: {cp.stderr.decode(errors='replace')[:1000]}")


def prepare_rw_ext4(img: Path, target_mb: int, env: Dict[str, str]) -> None:
    run(["avbtool", "erase_footer", "--image", str(img)], env=env, check=False)
    run_e2fsck(img, env)
    run(["resize2fs", "-f", str(img), f"{target_mb}M"], env=env)
    run_e2fsck(img, env, ["-E", "unshare_blocks"])
    run_e2fsck(img, env)


def run_debugfs_script(img: Path, commands: List[str], env: Dict[str, str], *, allow_missing: bool = False) -> None:
    if not commands:
        return
    cp = run(["debugfs", "-w", str(img)], env=env, input_bytes=("\n".join(commands) + "\n").encode("utf-8"))
    bad: List[str] = []
    for ln in cp.stderr.decode(errors="replace").splitlines():
        s = ln.strip()
        if not s or s.startswith("debugfs "):
            continue
        if allow_missing and ("File not found" in s or "Directory not empty" in s):
            continue
        bad.append(s)
    if bad:
        raise RuntimeError(f"debugfs errors on {img}:\n" + "\n".join(bad[:15]))


def write_ctx_files(ctx_dir: Path, contexts: set[str]) -> Dict[str, Path]:
    ctx_dir.mkdir(parents=True, exist_ok=True)
    out: Dict[str, Path] = {}
    for i, c in enumerate(sorted(contexts)):
        p = ctx_dir / f"ctx_{i}.bin"
        p.write_bytes(c.encode("utf-8") + b"\x00")
        out[c] = p
    return out


def debugfs_stat(img: Path, img_path: str, env: Dict[str, str]) -> Dict[str, object]:
    out = run(["debugfs", "-R", f'stat "{img_path}"', str(img)], env=env).stdout.decode(errors="replace")
    m_mode = re.search(r"Type:\s+(\S+)\s+Mode:\s+0([0-7]+)", out)
    m_ug = re.search(r"User:\s+(\d+)\s+Group:\s+(\d+)", out)
    m_sz = re.search(r"Size:\s+(\d+)", out)
    if not (m_mode and m_ug and m_sz):
        raise RuntimeError(f"debugfs stat failed for {img}:{img_path}")
    ea = run(["debugfs", "-R", f'ea_get "{img_path}" security.selinux', str(img)], env=env).stdout.decode(errors="replace")
    m_ctx = re.search(r'security\.selinux \((\d+)\) = "([^"\\]+)\\000"', ea)
    ctx = m_ctx.group(2) if m_ctx else None
    return {
        "type": m_mode.group(1),
        "mode_oct": f"0{m_mode.group(2)}",
        "uid": int(m_ug.group(1)),
        "gid": int(m_ug.group(2)),
        "size": int(m_sz.group(1)),
        "selinux": ctx,
        "nul_terminated": bool(m_ctx and int(m_ctx.group(1)) == len(ctx) + 1),
    }


def lookup_selinux_labels(
    merged_fc: Path,
    mountpoint: str,
    rel_paths_with_types: List[Tuple[str, str]],
    env: Dict[str, str],
) -> Dict[str, str]:
    with tempfile.TemporaryDirectory(prefix="aosp_xr_lbl_") as td:
        tdp = Path(td)
        root = tdp / "root"
        root.mkdir()
        for rel, kind in sorted(rel_paths_with_types, key=lambda x: (x[0].count("/"), x[1] != "d", x[0])):
            p = root / rel
            if kind == "d":
                p.mkdir(parents=True, exist_ok=True)
            elif kind == "l":
                p.parent.mkdir(parents=True, exist_ok=True)
                if not p.exists() and not p.is_symlink():
                    os.symlink("/system/system_ext", p)
            else:
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"x")
        img = tdp / "lbl.img"
        img.write_bytes(b"\x00" * (8 * 1024 * 1024))
        run(["mke2fs", "-t", "ext4", "-b", "4096", "-F", str(img)], env=env)
        run(["e2fsdroid", "-e", "-a", mountpoint, "-f", str(root), "-S", str(merged_fc), str(img)], env=env)
        labels: Dict[str, str] = {}
        for rel, _ in rel_paths_with_types:
            cp = run(["debugfs", "-R", f'ea_get "/{rel}" security.selinux', str(img)], env=env)
            m = re.search(r'security\.selinux \(\d+\) = "([^"\\]+)\\000"', cp.stdout.decode(errors="replace"))
            if not m:
                raise RuntimeError(f"Failed selinux lookup for {mountpoint}/{rel}")
            labels[rel] = m.group(1)
        return labels


def walk_ext4_via_debugfs(img: Path, env: Dict[str, str]) -> List[Dict[str, object]]:
    entries: List[Dict[str, object]] = []
    visited: set[str] = set()

    def walk_dir(dpath: str) -> None:
        if dpath in visited:
            return
        visited.add(dpath)
        for line in run(["debugfs", "-R", f'ls -l "{dpath}"', str(img)], env=env).stdout.decode(errors="replace").splitlines():
            m = re.match(r"^\s*(\d+)\s+([0-7]+)\s+\(\d+\)\s+(\d+)\s+(\d+)\s+(\d+)\s+\S+\s+\S+\s+(.+)$", line.strip())
            if not m:
                continue
            mode_full = int(m.group(2), 8)
            name = m.group(6).strip()
            if name in (".", "..", "lost+found"):
                continue
            full = f"/{name}" if dpath == "/" else f"{dpath}/{name}"
            ftype = mode_full & 0o170000
            kind = "d" if ftype == 0o040000 else ("l" if ftype == 0o120000 else "f")
            ea_se = run(["debugfs", "-R", f'ea_get "{full}" security.selinux', str(img)], env=env, check=False)
            m_ctx = re.search(r'security\.selinux \(\d+\) = "([^"\\]+)\\000"', ea_se.stdout.decode(errors="replace"))
            sym = None
            if kind == "l":
                st_out = run(["debugfs", "-R", f'stat "{full}"', str(img)], env=env).stdout.decode(errors="replace")
                m_lnk = re.search(r'Fast link dest:\s+"([^"]+)"', st_out)
                sym = (
                    m_lnk.group(1)
                    if m_lnk
                    else run(["debugfs", "-R", f'cat "{full}"', str(img)], env=env).stdout.decode(errors="replace").rstrip("\x00")
                )
            entries.append(
                {
                    "path": full,
                    "kind": kind,
                    "mode_full": mode_full,
                    "uid": int(m.group(3)),
                    "gid": int(m.group(4)),
                    "size": int(m.group(5)),
                    "selinux": m_ctx.group(1) if m_ctx else None,
                    "symlink_target": sym,
                }
            )
            if kind == "d":
                walk_dir(full)

    walk_dir("/")
    return entries


def extract_ikconfig_from_boot(boot_img: Path, out_cfg: Path) -> Tuple[int, str]:
    """Validate Android boot_img v0-2 header, extract kernel IKCONFIG, and parse Linux X.Y.Z release."""
    raw = boot_img.read_bytes()
    if len(raw) < PAGE_SIZE or raw[:8] != b"ANDROID!":
        raise ValueError(f"Invalid Android boot image magic in {boot_img}")
    _, ksize, _, _, _, _, _, _, page_size, hdr_ver = struct.unpack_from("<8s9I", raw, 0)
    if hdr_ver not in (0, 1, 2) or page_size not in (2048, 4096, 8192, 16384):
        raise ValueError(f"Unsupported boot header version={hdr_ver} page_size={page_size}")
    if ksize == 0 or page_size + ksize > len(raw):
        raise ValueError(f"Truncated kernel payload in {boot_img}")
    kblob = raw[page_size : page_size + ksize]
    kernel_raw = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(kblob) if kblob[:2] == b"\x1f\x8b" else kblob
    m_ver = re.search(rb"Linux version (\d+\.\d+\.\d+)", kernel_raw)
    kver = m_ver.group(1).decode("ascii") if m_ver else "4.19.157"
    st = kernel_raw.find(b"IKCFG_ST")
    ed = kernel_raw.find(b"IKCFG_ED", st if st >= 0 else 0)
    if st < 0 or ed < 0:
        raise RuntimeError("IKCFG_ST..IKCFG_ED not found inside .965 kernel image")
    cfg_bytes = gzip.decompress(kernel_raw[st + 8 : ed])
    out_cfg.write_bytes(cfg_bytes)
    return len(cfg_bytes.decode("utf-8", errors="replace").splitlines()), kver


def build_signed_vndk30_apex(
    *,
    stock_965_sysext: Path,
    android_jar: Path,
    avb_key_pem: Path,
    avb_key_pub: Path,
    pub_pem: Path,
    work: Path,
    env: Dict[str, str],
) -> Tuple[Path, Dict[str, object]]:
    print("=== [STEP 1] Building 4K-aligned AVB+APK-signed com.android.vndk.v30.apex ===", flush=True)
    stage_root = work / "vndk30_stage"
    if stage_root.exists():
        shutil.rmtree(stage_root)
    stage_root.mkdir(parents=True)

    run(["debugfs", "-R", f'rdump /apex/com.android.vndk.v30 "{stage_root}"', str(stock_965_sysext)], env=env)
    apex_src = stage_root / "com.android.vndk.v30"
    if not (apex_src / "lib64/libhidlbase.so").is_file():
        raise FileNotFoundError("Missing libhidlbase.so in .965 com.android.vndk.v30")
    if not (apex_src / "etc/llndk.libraries.30.txt").is_file():
        raise FileNotFoundError("Missing llndk.libraries.30.txt in .965 com.android.vndk.v30")

    manifest_pb = work / "vndk30_apex_manifest.pb"
    if not (apex_src / "apex_manifest.pb").is_file():
        raise FileNotFoundError("Missing apex_manifest.pb in .965 com.android.vndk.v30")
    shutil.move(str(apex_src / "apex_manifest.pb"), str(manifest_pb))
    if (apex_src / "apex_manifest.json").is_file():
        (apex_src / "apex_manifest.json").unlink()

    fc = work / "vndk30.file_contexts"
    fc.write_text(
        "(/.*)? u:object_r:system_file:s0\n"
        "/etc(/.*)? u:object_r:system_file:s0\n"
        "/lib(64)?(/.*)? u:object_r:system_lib_file:s0\n",
        encoding="utf-8",
    )
    canned = work / "vndk30.canned_fs_config"
    lines = ["/ 0 2000 0755", "/apex_manifest.pb 0 0 0644", "/apex_manifest.json 0 0 0644"]
    file_count = 0
    for root, dirs, files in os.walk(apex_src):
        rel_r = os.path.relpath(root, apex_src)
        for d in sorted(dirs):
            p = d if rel_r == "." else f"{rel_r}/{d}"
            lines.append(f"/{p} 0 2000 0755")
        for fn in sorted(files):
            p = fn if rel_r == "." else f"{rel_r}/{fn}"
            lines.append(f"/{p} 0 0 0644")
            file_count += 1
    canned.write_text("\n".join(sorted(set(lines))) + "\n", encoding="utf-8")

    am = work / "vndk30.AndroidManifest.xml"
    am.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.android.vndk.v30">\n'
        '  <application android:hasCode="false" />\n'
        "</manifest>\n",
        encoding="utf-8",
    )

    unsigned_apex = work / "com.android.vndk.v30.unsigned.apex"
    aligned_apex = work / "com.android.vndk.v30.aligned.apex"
    final_apex = work / "com.android.vndk.v30.apex"

    run(
        [
            "apexer",
            "--force",
            "--apexer_tool_path",
            env["PATH"],
            "--android_jar_path",
            str(android_jar),
            "--android_manifest",
            str(am),
            "--file_contexts",
            str(fc),
            "--canned_fs_config",
            str(canned),
            "--key",
            str(avb_key_pem),
            "--pubkey",
            str(avb_key_pub),
            "--payload_type",
            "image",
            "--payload_fs_type",
            "ext4",
            "--target_sdk_version",
            "34",
            "--min_sdk_version",
            "30",
            "--do_not_check_keyname",
            "--manifest",
            str(manifest_pb),
            str(apex_src),
            str(unsigned_apex),
        ],
        env=env,
    )

    cert_pem = work / "aosp_xr_local_apex.x509.pem"
    key_pk8 = work / "aosp_xr_local_apex.pk8"
    zipalign_bin = resolve_tool_on_path("zipalign", env)
    apksigner_bin = resolve_tool_on_path("apksigner", env, check_args=["--version"])
    debugfs_bin = resolve_tool_on_path("debugfs", env)

    prev_umask = os.umask(0o077)
    try:
        run(
            [
                "openssl",
                "req",
                "-batch",
                "-new",
                "-x509",
                "-passin",
                "pass:",
                "-key",
                str(avb_key_pem),
                "-out",
                str(cert_pem),
                "-days",
                "3650",
                "-subj",
                "/CN=AOSP-XR-Local-APEX/O=AOSP-XR",
            ],
            env=env,
        )
        run(
            [
                "openssl",
                "pkcs8",
                "-topk8",
                "-inform",
                "PEM",
                "-outform",
                "DER",
                "-passin",
                "pass:",
                "-in",
                str(avb_key_pem),
                "-out",
                str(key_pk8),
                "-nocrypt",
            ],
            env=env,
        )
        # Align ALL uncompressed entries (including apex_payload.img) to 4096-byte pages.
        run([zipalign_bin, "-f", "4096", str(unsigned_apex), str(aligned_apex)], env=env)
        sign_help = run([apksigner_bin, "sign", "--help"], env=env, check=False).stdout.decode(errors="replace")
        align_flags = ["--alignment-preserved"] if "--alignment-preserved" in sign_help else []
        run(
            [
                apksigner_bin,
                "sign",
                *align_flags,
                "--v1-signing-enabled",
                "true",
                "--v2-signing-enabled",
                "true",
                "--v3-signing-enabled",
                "true",
                "--key",
                str(key_pk8),
                "--cert",
                str(cert_pem),
                "--out",
                str(final_apex),
                str(aligned_apex),
            ],
            env=env,
        )
    finally:
        os.umask(prev_umask)
        for secret in (key_pk8, cert_pem):
            if secret.exists():
                secret.unlink()

    apk_out = run([apksigner_bin, "verify", "--verbose", "--min-sdk-version", "21", str(final_apex)], env=env).stdout.decode()
    for scheme in ("v1 scheme (JAR signing): true", "v2 scheme (APK Signature Scheme v2): true", "v3 scheme (APK Signature Scheme v3): true"):
        if scheme not in apk_out:
            raise RuntimeError(f"APEX APK signature verification missing {scheme}")

    with zipfile.ZipFile(final_apex) as z:
        info = z.getinfo("apex_payload.img")
        with final_apex.open("rb") as f:
            f.seek(info.header_offset)
            _, _, _, _, _, _, _, _, _, nlen, elen = struct.unpack("<4sHHHHHIIIHH", f.read(30))
            data_off = info.header_offset + 30 + nlen + elen
        payload_size = info.file_size
        if info.compress_type != 0 or data_off % PAGE_SIZE != 0 or payload_size % PAGE_SIZE != 0:
            raise RuntimeError(f"Bad APEX payload alignment: comp={info.compress_type}, off={data_off}, size={payload_size}")
        outer_pb = z.read("apex_manifest.pb")
        if z.read("apex_pubkey") != avb_key_pub.read_bytes():
            raise RuntimeError("APEX embedded pubkey mismatch")
        payload_tmp = work / "vndk30_payload_chk.img"
        payload_tmp.write_bytes(z.read("apex_payload.img"))

    run(["avbtool", "verify_image", "--image", str(payload_tmp), "--key", str(pub_pem)], env=env)
    inner_pb = run(["debugfs", "-R", "cat /apex_manifest.pb", str(payload_tmp)], env=env).stdout
    if inner_pb != outer_pb:
        raise RuntimeError("vndk30 outer vs inner apex_manifest.pb mismatch")
    deapex_list = run(["deapexer", "--debugfs_path", debugfs_bin, "list", str(final_apex)], env=env).stdout.decode()
    if "./lib64/libhidlbase.so" not in deapex_list and "lib64/libhidlbase.so" not in deapex_list:
        raise RuntimeError("deapexer check missing libhidlbase.so")
    payload_tmp.unlink()

    meta = {
        "apex_bytes": final_apex.stat().st_size,
        "apex_sha256": sha256_file(final_apex),
        "payload_offset": data_off,
        "payload_size": payload_size,
        "file_count": file_count,
        "apk_signed_v1_v2_v3": True,
        "avb_verified": True,
        "outer_eq_inner_manifest": True,
    }
    print(f"  VNDK-30 APEX PASS: {meta['apex_bytes']} B, payload off={data_off} size={payload_size}, {file_count} files", flush=True)
    return final_apex, meta


def _collect_rm_tree(img_p: Path, dpath: str, env: Dict[str, str]) -> List[str]:
    cmds: List[str] = []
    out = run(["debugfs", "-R", f'ls -p "{dpath}"', str(img_p)], env=env).stdout.decode()
    for ln in out.splitlines():
        if not ln.startswith("/"):
            continue
        parts = ln.split("/")
        if len(parts) < 6:
            continue
        mode_oct = int(parts[2], 8)
        nm = parts[5]
        if nm in (".", "..") or not nm:
            continue
        child = f"{dpath}/{nm}"
        if (mode_oct & 0o170000) == 0o040000:
            cmds.extend(_collect_rm_tree(img_p, child, env))
            cmds.append(f'rmdir "{child}"')
        else:
            cmds.append(f'rm "{child}"')
    return cmds


def _unpack_gxr_super(
    *,
    sdk_zip: Optional[Path],
    gxr_super_img: Optional[Path],
    work: Path,
    out_dir: Path,
    env: Dict[str, str],
) -> Tuple[Path, Path, Path, Optional[Dict[str, str]]]:
    if bool(sdk_zip) == bool(gxr_super_img):
        raise ValueError("Provide exactly one of --sdk-zip or --gxr-super-img")
    unpacked = work / "gxr"
    unpacked.mkdir(parents=True, exist_ok=True)
    raw_super = work / "gxr_super.raw"
    ramdisk_assets: Optional[Dict[str, str]] = None

    try:
        if sdk_zip is not None:
            print(f"=== [UNPACK] Streaming arm64-v8a/system.img & ramdisk.img from {sdk_zip.name} ===", flush=True)
            with zipfile.ZipFile(sdk_zip) as zf:
                sys_hits = [n for n in zf.namelist() if n.endswith("/system.img") or n == "system.img"]
                if len(sys_hits) != 1:
                    raise ValueError(f"Expected exactly 1 system.img inside {sdk_zip}, found {sys_hits}")
                sys_member = sys_hits[0]
                # Stream skipping the 2 MiB emulator GPT header straight into raw_super.
                with zf.open(sys_member) as src, raw_super.open("wb") as dst:
                    skip = 2 * 1024 * 1024
                    while skip > 0:
                        chunk = src.read(min(skip, 1 << 20))
                        if not chunk:
                            raise EOFError("Truncated SDK system.img before 2 MiB super offset")
                        skip -= len(chunk)
                    shutil.copyfileobj(src, dst, 4 * 1024 * 1024)
                rd_hits = [n for n in zf.namelist() if n.endswith("/ramdisk.img") or n == "ramdisk.img"]
                if len(rd_hits) > 1:
                    raise ValueError(f"Ambiguous ramdisk.img members in {sdk_zip}: {rd_hits}")
                if len(rd_hits) == 1:
                    ramdisk_assets = extract_sdk_ramdisk_assets(zf.read(rd_hits[0]), out_dir / "sdk_ramdisk", env=env)
        else:
            assert gxr_super_img is not None
            print(f"=== [UNPACK] Extracting super partitions from {gxr_super_img} ===", flush=True)
            run(["dd", f"if={gxr_super_img}", f"of={raw_super}", "bs=1M", "skip=2", "status=none"], env=env)
        run(
            ["lpunpack", "--partition=system", "--partition=system_ext", "--partition=product", str(raw_super), str(unpacked)],
            env=env,
        )
    finally:
        if raw_super.exists():
            raw_super.unlink()

    return unpacked / "system.img", unpacked / "system_ext.img", unpacked / "product.img", ramdisk_assets


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sdk-zip", type=Path, help="Official Google Android XR 34_r04 SDK zip")
    ap.add_argument("--gxr-super-img", type=Path, help="Pre-extracted Google XR arm64-v8a/system.img super disk")
    ap.add_argument("--htc-965-dir", type=Path, help="Directory with reconstructed .965 vendor/odm/system_ext/boot images")
    ap.add_argument("--vendor-965", type=Path, help="Override path to reconstructed .965 vendor.img")
    ap.add_argument("--odm-965", type=Path, help="Override path to reconstructed .965 odm.img")
    ap.add_argument("--sysext-965", type=Path, help="Override path to reconstructed .965 system_ext.img")
    ap.add_argument("--boot-965", type=Path, help="Override path to reconstructed .965 boot.img (IKCONFIG source)")
    ap.add_argument("--vndk29-apex", type=Path, help="Optional com.android.vndk.v29.apex for legacy KM3 support libs")
    ap.add_argument("--avb-key", type=Path, help="User RSA-4096 PEM private key (mutually exclusive with --generate-avb-key)")
    ap.add_argument("--avb-pubkey", type=Path, help="Optional .avbpubkey (auto-extracted from --avb-key if omitted)")
    ap.add_argument("--generate-avb-key", action="store_true", help="Generate a fresh per-user RSA-4096 AVB keypair in --out-dir/keys")
    ap.add_argument("--android-jar", type=Path, required=True, help="Path to Android SDK android.jar (API 34) for apexer")
    ap.add_argument("--hosttools-dir", type=Path, action="append", default=[], help="Extra bin directory for AOSP hosttools (repeatable)")
    ap.add_argument("--out-dir", type=Path, required=True, help="New output directory (refuses overwrite)")
    return ap


def _optional_debugfs_dump(img: Path, img_path: str, dst: Path, env: Dict[str, str]) -> bool:
    """Dump an optional file from an ext4 image; return True only if the inode exists and dumped cleanly."""
    chk = run(["debugfs", "-R", f'stat "{img_path}"', str(img)], env=env, check=False)
    if "Inode:" not in chk.stdout.decode(errors="replace"):
        return False
    run(["debugfs", "-R", f'dump "{img_path}" "{dst}"', str(img)], env=env)
    return dst.is_file() and dst.stat().st_size > 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    # Validate all arguments BEFORE creating out_dir.
    if bool(args.sdk_zip) == bool(args.gxr_super_img):
        raise ValueError("Provide exactly one of --sdk-zip or --gxr-super-img")
    if bool(args.avb_key) == bool(args.generate_avb_key):
        raise ValueError("Specify exactly one of --avb-key or --generate-avb-key")
    android_jar = args.android_jar.expanduser().resolve()
    if not android_jar.is_file():
        raise FileNotFoundError(f"Missing --android-jar: {android_jar}")
    stock_965_vendor = resolve_htc_965_image(args.htc_965_dir, args.vendor_965, "vendor")
    stock_965_odm = resolve_htc_965_image(args.htc_965_dir, args.odm_965, "odm")
    stock_965_sysext = resolve_htc_965_image(args.htc_965_dir, args.sysext_965, "system_ext")
    stock_965_boot = resolve_htc_965_image(args.htc_965_dir, args.boot_965, "boot")

    env = build_tool_env(args.hosttools_dir)
    out_dir = args.out_dir.expanduser().resolve()
    if out_dir.exists():
        raise FileExistsError(f"Refusing to overwrite existing output directory: {out_dir}")
    work = out_dir / "work"
    se_dir = out_dir / "sepolicy"
    for d in (out_dir, work, se_dir):
        d.mkdir(parents=True, exist_ok=True)

    prev_umask = os.umask(0o077)
    try:
        if args.generate_avb_key:
            keys_dir = out_dir / "keys"
            keys_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(keys_dir, 0o700)
            avb_key_pem = keys_dir / "aosp_xr_avb.pem"
            run(["openssl", "genrsa", "-out", str(avb_key_pem), "4096"], env=env)
            os.chmod(avb_key_pem, 0o600)
            avb_key_pub = keys_dir / "aosp_xr_avb.avbpubkey"
            run(["avbtool", "extract_public_key", "--key", str(avb_key_pem), "--output", str(avb_key_pub)], env=env)
        else:
            avb_key_pem = args.avb_key.expanduser().resolve()
            derived_pub = work / "derived.avbpubkey"
            run(["avbtool", "extract_public_key", "--key", str(avb_key_pem), "--output", str(derived_pub)], env=env)
            if args.avb_pubkey:
                avb_key_pub = args.avb_pubkey.expanduser().resolve()
                if avb_key_pub.read_bytes() != derived_pub.read_bytes():
                    raise ValueError("--avb-pubkey does not match public key derived from --avb-key")
            else:
                avb_key_pub = out_dir / "aosp_xr_avb.avbpubkey"
                shutil.copyfile(derived_pub, avb_key_pub)
    finally:
        os.umask(prev_umask)

    pub_pem = out_dir / "aosp_xr_avb.pub.pem"
    run(["openssl", "pkey", "-passin", "pass:", "-in", str(avb_key_pem), "-pubout", "-out", str(pub_pem)], env=env)

    # Step 1: Build com.android.vndk.v30.apex
    vndk30_apex, vndk30_meta = build_signed_vndk30_apex(
        stock_965_sysext=stock_965_sysext,
        android_jar=android_jar,
        avb_key_pem=avb_key_pem,
        avb_key_pub=avb_key_pub,
        pub_pem=pub_pem,
        work=work,
        env=env,
    )
    shutil.copyfile(vndk30_apex, out_dir / "com.android.vndk.v30.apex")

    # Unpack Google XR Android 14 system, system_ext, product
    gxr_sys, gxr_sysext, gxr_prod, ramdisk_assets = _unpack_gxr_super(
        sdk_zip=args.sdk_zip.expanduser().resolve() if args.sdk_zip else None,
        gxr_super_img=args.gxr_super_img.expanduser().resolve() if args.gxr_super_img else None,
        work=work,
        out_dir=out_dir,
        env=env,
    )

    # Step 2 (Gate 1): SELinux 30.0 remediation + strict neverallow audit + checkfc
    print("=== [GATE 1] SELinux 30.0 remediation, strict neverallow audit, checkfc ===", flush=True)
    se_inputs = [
        ("00_plat.cil", gxr_sys, "/system/etc/selinux/plat_sepolicy.cil"),
        ("01_30.0.cil", gxr_sys, "/system/etc/selinux/mapping/30.0.cil"),
        ("02_30.0.compat.cil", gxr_sys, "/system/etc/selinux/mapping/30.0.compat.cil"),
        ("03_prod.cil", gxr_prod, "/etc/selinux/product_sepolicy.cil"),
        ("04_plat_pub.cil", stock_965_vendor, "/etc/selinux/plat_pub_versioned.cil"),
        ("05_vendor_orig.cil", stock_965_vendor, "/etc/selinux/vendor_sepolicy.cil"),
        ("plat_fc", gxr_sys, "/system/etc/selinux/plat_file_contexts"),
        ("prod_fc", gxr_prod, "/etc/selinux/product_file_contexts"),
        ("vendor_fc_orig", stock_965_vendor, "/etc/selinux/vendor_file_contexts"),
        ("plat_pc", gxr_sys, "/system/etc/selinux/plat_property_contexts"),
        ("prod_pc", gxr_prod, "/etc/selinux/product_property_contexts"),
        ("vendor_pc", stock_965_vendor, "/etc/selinux/vendor_property_contexts"),
    ]
    for fn, img, p in se_inputs:
        dst = se_dir / fn
        run(["debugfs", "-R", f'dump "{p}" "{dst}"', str(img)], env=env)
        if not dst.is_file():
            raise FileNotFoundError(f"debugfs dump failed to extract {p} from {img}")

    # Probe optional partition CILs / file_contexts so Gate 1 matches exactly what Android init compiles at boot.
    optional_cil_specs = [
        ("02b_sysext.cil", gxr_sysext, "/etc/selinux/system_ext_sepolicy.cil"),
        ("02c_sysext_30.0.cil", gxr_sysext, "/etc/selinux/mapping/30.0.cil"),
        ("03b_prod_30.0.cil", gxr_prod, "/etc/selinux/mapping/30.0.cil"),
        ("06_odm.cil", stock_965_odm, "/etc/selinux/odm_sepolicy.cil"),
    ]
    extra_cils: List[Path] = []
    optional_se_status: Dict[str, bool] = {}
    for fn, img, p in optional_cil_specs:
        dst = se_dir / fn
        present = _optional_debugfs_dump(img, p, dst, env)
        optional_se_status[fn] = present
        if present:
            extra_cils.append(dst)

    extra_fcs: List[Path] = []
    for fn, img, p in (
        ("sysext_fc", gxr_sysext, "/etc/selinux/system_ext_file_contexts"),
        ("odm_fc", stock_965_odm, "/etc/selinux/odm_file_contexts"),
    ):
        dst = se_dir / fn
        present = _optional_debugfs_dump(img, p, dst, env)
        optional_se_status[fn] = present
        if present:
            extra_fcs.append(dst)

    dup_pc = sorted(
        (parse_property_context_keys((se_dir / "plat_pc").read_text()) | parse_property_context_keys((se_dir / "prod_pc").read_text()))
        & parse_property_context_keys((se_dir / "vendor_pc").read_text())
    )
    if dup_pc:
        raise ValueError(f"Unexpected duplicate vendor_property_contexts keys: {dup_pc}")

    merged_vendor_txt, stripped_count = remediate_vendor_sepolicy_cil((se_dir / "05_vendor_orig.cil").read_text())
    merged_vendor_cil = se_dir / "vendor_sepolicy_stage_c.cil"
    merged_vendor_cil.write_text(merged_vendor_txt, encoding="utf-8")

    cil_inputs = [
        str(se_dir / "00_plat.cil"),
        str(se_dir / "01_30.0.cil"),
        str(se_dir / "02_30.0.compat.cil"),
        str(se_dir / "03_prod.cil"),
        *[str(p) for p in extra_cils],
        str(se_dir / "04_plat_pub.cil"),
        str(merged_vendor_cil),
    ]
    strict_cp = run(
        ["secilc", "-m", "-M", "true", "-G", "-c", "30", *cil_inputs, "-o", str(se_dir / "sepolicy_strict_discard.bin"), "-f", "/dev/null"],
        env=env,
        check=False,
    )
    strict_err = strict_cp.stderr.decode(errors="replace")
    (out_dir / "gate1_strict_secilc_stderr.txt").write_text(
        f"strict_secilc_rc={strict_cp.returncode}\n--- STDERR ---\n{strict_err.replace(str(out_dir), '<OUT>')}",
        encoding="utf-8",
    )
    strict_audit = audit_strict_secilc_output(strict_cp.returncode, strict_err)
    if (se_dir / "sepolicy_strict_discard.bin").exists():
        (se_dir / "sepolicy_strict_discard.bin").unlink()

    sepol_bin = se_dir / "sepolicy_stage_c.bin"
    run(
        ["secilc", "-m", "-M", "true", "-G", "-N", "-c", "30", *cil_inputs, "-o", str(sepol_bin), "-f", "/dev/null"],
        env=env,
    )

    plat_fc_new = se_dir / "plat_file_contexts_stage_c"
    plat_fc_new.write_text(patch_plat_file_contexts((se_dir / "plat_fc").read_text()), encoding="utf-8")
    vendor_fc_new = se_dir / "vendor_file_contexts_stage_c"
    vendor_fc_new.write_text(patch_vendor_file_contexts((se_dir / "vendor_fc_orig").read_text()), encoding="utf-8")
    merged_fc = se_dir / "merged_stage_c_file_contexts"
    merged_fc.write_text(
        "\n".join(
            [plat_fc_new.read_text(), (se_dir / "prod_fc").read_text(), *(p.read_text() for p in extra_fcs), vendor_fc_new.read_text()]
        )
        + "\n",
        encoding="utf-8",
    )
    run(["checkfc", str(sepol_bin), str(merged_fc)], env=env)
    print(f"  GATE 1 PASS (vendor allow_violations=0, stripped={stripped_count}, optional_se={optional_se_status}, checkfc=PASS)", flush=True)

    # Step 3A: Bake system.img
    print("=== [GATE 2A] Baking Stage-C system.img (API-34 + consolidated system_ext + VNDK-30 APEX) ===", flush=True)
    sys_img = work / "system.img"
    shutil.copyfile(gxr_sys, sys_img)
    prepare_rw_ext4(sys_img, 2048, env)

    sysext_dump = work / "gxr_sysext_files"
    sysext_dump.mkdir()
    sysext_entries = walk_ext4_via_debugfs(gxr_sysext, env)
    run(["debugfs", "-R", f'rdump / "{sysext_dump}"', str(gxr_sysext)], env=env)

    se_vintf = sysext_dump / "etc/vintf/manifest.xml"
    orig_se_vintf = se_vintf.read_text()
    if "<version>34</version>" not in orig_se_vintf:
        raise ValueError("Expected <version>34</version> in system_ext VINTF manifest")
    se_vintf.write_text(
        orig_se_vintf.replace("</manifest>", "    <vendor-ndk>\n        <version>30</version>\n    </vendor-ndk>\n</manifest>"),
        encoding="utf-8",
    )

    pub_wave_placeholder = work / "public.libraries-vive-wave.txt"
    pub_wave_placeholder.write_text("# AOSP-XR Stage-C mountpoint placeholder\n", encoding="utf-8")

    sys_bprop_orig = work / "system_build.prop.orig"
    run(["debugfs", "-R", f'dump /system/build.prop "{sys_bprop_orig}"', str(sys_img)], env=env)
    sys_bprop_new = work / "system_build.prop.stage_c"
    sys_bprop_new.write_text(sys_bprop_orig.read_text().rstrip("\n") + "\nro.apex.updatable=true\n", encoding="utf-8")

    cgroups_orig = work / "cgroups.json.orig"
    run(["debugfs", "-R", f'dump /system/etc/cgroups.json "{cgroups_orig}"', str(sys_img)], env=env)
    cgroups_new = work / "cgroups.json.stage_c"
    cgroups_new.write_text(patch_cgroups_optional_freezer(cgroups_orig.read_text()), encoding="utf-8")

    dev_fcm_orig = work / "compatibility_matrix.device.xml.orig"
    run(["debugfs", "-R", f'dump /system/etc/vintf/compatibility_matrix.device.xml "{dev_fcm_orig}"', str(sys_img)], env=env)
    dev_fcm_new = work / "compatibility_matrix.device.xml.stage_c"
    dev_fcm_new.write_text(patch_device_fcm_qti_hals(dev_fcm_orig.read_text()), encoding="utf-8")

    sys_stage_files = [
        ("system/system_ext/apex/com.android.vndk.v30.apex", vndk30_apex, 0o100644, 0, 0),
        ("system/system_ext/etc/public.libraries-vive-wave.txt", pub_wave_placeholder, 0o100644, 0, 0),
        ("system/etc/selinux/plat_file_contexts", plat_fc_new, 0o100644, 0, 0),
        ("system/build.prop", sys_bprop_new, 0o100600, 0, 0),
        ("system/etc/cgroups.json", cgroups_new, 0o100644, 0, 0),
        ("system/etc/vintf/compatibility_matrix.device.xml", dev_fcm_new, 0o100644, 0, 0),
    ]
    sys_dirs = ["system/system_ext", "system/system_ext/apex", "system/system_ext/etc"]
    sys_labels = lookup_selinux_labels(
        merged_fc,
        "/",
        [("system_ext", "l")]
        + [(d, "d") for d in sys_dirs]
        + [(r, "f") for r, _, _, _, _ in sys_stage_files]
        + [("system/system_ext/etc/vintf/manifest.xml", "f")],
        env,
    )
    sys_ctxs = write_ctx_files(
        work / "ctx_sys", set(sys_labels.values()) | {str(e["selinux"]) for e in sysext_entries if e["selinux"]}
    )

    sysext_dirs = {f'/system/system_ext{e["path"]}' for e in sysext_entries if e["kind"] == "d"}
    s_cleanup = ["rmdir /system_ext", "rm /system/system_ext"] + [f'rm "/{rel}"' for rel, _, _, _, _ in sys_stage_files]
    run_debugfs_script(sys_img, s_cleanup, env, allow_missing=True)

    scmds = [
        "symlink /system_ext /system/system_ext",
        "set_inode_field /system_ext mode 0120777",
        "set_inode_field /system_ext uid 0",
        "set_inode_field /system_ext gid 0",
        f'ea_set -f "{sys_ctxs[sys_labels["system_ext"]]}" /system_ext security.selinux',
        "mkdir /system/system_ext",
        "set_inode_field /system/system_ext mode 040755",
        "set_inode_field /system/system_ext uid 0",
        "set_inode_field /system/system_ext gid 0",
        f'ea_set -f "{sys_ctxs[sys_labels["system/system_ext"]]}" /system/system_ext security.selinux',
    ]
    for e in sysext_entries:
        tp = f'/system/system_ext{e["path"]}'
        if e["kind"] == "d":
            scmds.append(f'mkdir "{tp}"')
        elif e["kind"] == "l":
            scmds.append(f'symlink "{tp}" "{e["symlink_target"]}"')
        else:
            scmds.append(f'write "{sysext_dump / str(e["path"]).lstrip("/")}" "{tp}"')
        scmds.extend(
            [
                f'set_inode_field "{tp}" mode {oct(int(e["mode_full"])).replace("0o", "0")}',
                f'set_inode_field "{tp}" uid {e["uid"]}',
                f'set_inode_field "{tp}" gid {e["gid"]}',
            ]
        )
        if e["selinux"]:
            scmds.append(f'ea_set -f "{sys_ctxs[str(e["selinux"])]}" "{tp}" security.selinux')
    for d in sys_dirs[1:]:
        if f"/{d}" not in sysext_dirs:
            scmds.append(f'mkdir "/{d}"')
        scmds.extend(
            [
                f'set_inode_field "/{d}" mode 040755',
                f'set_inode_field "/{d}" uid 0',
                f'set_inode_field "/{d}" gid 0',
                f'ea_set -f "{sys_ctxs[sys_labels[d]]}" "/{d}" security.selinux',
            ]
        )
    for rel, hsrc, mode_full, uid, gid in sys_stage_files:
        scmds.extend(
            [
                f'write "{hsrc}" "/{rel}"',
                f'set_inode_field "/{rel}" mode {oct(mode_full).replace("0o", "0")}',
                f'set_inode_field "/{rel}" uid {uid}',
                f'set_inode_field "/{rel}" gid {gid}',
                f'ea_set -f "{sys_ctxs[sys_labels[rel]]}" "/{rel}" security.selinux',
            ]
        )
    run_debugfs_script(sys_img, scmds, env, allow_missing=False)
    shutil.rmtree(sysext_dump)
    run_e2fsck(sys_img, env)
    run(["resize2fs", "-M", str(sys_img)], env=env)
    run(["resize2fs", str(sys_img), f"{math.ceil(sys_img.stat().st_size / 1048576) + 16}M"], env=env)
    run(["e2fsck", "-fn", str(sys_img)], env=env)

    # Step 3B: Bake product.img (strip any prior footer, clean e2fsck, ready for user AVB signing)
    print("=== [GATE 2B] Preparing Stage-C product.img ===", flush=True)
    prod_img = work / "product.img"
    shutil.copyfile(gxr_prod, prod_img)
    run(["avbtool", "erase_footer", "--image", str(prod_img)], env=env, check=False)
    run(["e2fsck", "-fn", str(prod_img)], env=env)

    # Step 3C: Bake vendor.img (.965)
    print("=== [GATE 2C] Baking Stage-C vendor.img (.965 + SELinux 30.0 + curated VINTF + stripped flashers) ===", flush=True)
    vnd_img = work / "vendor.img"
    shutil.copyfile(stock_965_vendor, vnd_img)
    prepare_rw_ext4(vnd_img, math.ceil(vnd_img.stat().st_size / 1048576) + 512, env)

    vdef_orig = work / "v965_default.prop.orig"
    run(["debugfs", "-R", f'dump /default.prop "{vdef_orig}"', str(vnd_img)], env=env)
    vdef_new = work / "v965_default.prop.stage_c"
    vdef_new.write_text(patch_vendor_default_prop(vdef_orig.read_text()), encoding="utf-8")

    vbprop_orig = work / "v965_build.prop.orig"
    run(["debugfs", "-R", f'dump /build.prop "{vbprop_orig}"', str(vnd_img)], env=env)
    vbprop_new = work / "v965_build.prop.stage_c"
    vbprop_new.write_text(patch_64bit_abilist_prop(vbprop_orig.read_text(), "vendor"), encoding="utf-8")

    vmanifest_new = work / "v965_manifest_stage_c.xml"
    vmanifest_new.write_text(STAGE_C_VENDOR_MANIFEST_XML, encoding="utf-8")

    vmixer_orig = work / "v965_mixer_paths_vive.xml.orig"
    run(["debugfs", "-R", f'dump /etc/mixer_paths_vive.xml "{vmixer_orig}"', str(vnd_img)], env=env)
    vmixer_new = work / "v965_mixer_paths_vive.xml.stage_c"
    vmixer_new.write_text(patch_mixer_paths_stereo_safe(vmixer_orig.read_text()), encoding="utf-8")

    km3_stage: List[Tuple[str, Path, int, int, int]] = []
    if args.vndk29_apex:
        km3_dir = work / "soft_km3_libs"
        km3_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(args.vndk29_apex.expanduser().resolve()) as z29:
            v29_payload = work / "vndk29_payload_km3.img"
            v29_payload.write_bytes(z29.read("apex_payload.img"))
        for lib_name in SOFT_KM3_SUPPORT_LIBS:
            dst_lib = km3_dir / lib_name
            run(["debugfs", "-R", f'dump "/lib64/{lib_name}" "{dst_lib}"', str(v29_payload)], env=env)
            if not dst_lib.is_file() or dst_lib.stat().st_size == 0:
                raise FileNotFoundError(f"Failed to extract {lib_name} from {args.vndk29_apex}")
            km3_stage.append((f"lib64/{lib_name}", dst_lib, 0o100644, 0, 0))
        v29_payload.unlink()

    frag_ls = run(["debugfs", "-R", "ls -p /etc/vintf/manifest", str(vnd_img)], env=env).stdout.decode()
    existing_frags = [
        l.split("/")[5]
        for l in frag_ls.splitlines()
        if l.startswith("/") and len(l.split("/")) >= 6 and l.split("/")[5] not in (".", "..")
    ]
    remove_frags = sorted(f for f in existing_frags if f not in KEEP_VENDOR_VINTF_FRAGMENTS)
    kept_frags = sorted(f for f in existing_frags if f in KEEP_VENDOR_VINTF_FRAGMENTS)
    if set(kept_frags) != KEEP_VENDOR_VINTF_FRAGMENTS:
        raise ValueError(f"Missing expected .965 VINTF fragments: {KEEP_VENDOR_VINTF_FRAGMENTS - set(kept_frags)}")

    vnd_files = [
        ("etc/vintf/manifest.xml", vmanifest_new, 0o100644, 0, 0),
        ("etc/mixer_paths_vive.xml", vmixer_new, 0o100644, 0, 0),
        ("etc/selinux/vendor_sepolicy.cil", merged_vendor_cil, 0o100644, 0, 0),
        ("etc/selinux/vendor_file_contexts", vendor_fc_new, 0o100644, 0, 0),
        ("default.prop", vdef_new, 0o100600, 0, 0),
        ("build.prop", vbprop_new, 0o100600, 0, 0),
        *km3_stage,
    ]
    vnd_labels = lookup_selinux_labels(
        merged_fc, "/vendor", [("etc/opx", "d")] + [(r, "f") for r, _, _, _, _ in vnd_files], env
    )
    vnd_ctxs = write_ctx_files(work / "ctx_vnd", set(vnd_labels.values()))

    v_cleanup: List[str] = [f'rm "{rc_path}"' for rc_path in STRIP_VENDOR_RC_FILES]
    v_cleanup.extend(f'rm "/etc/vintf/manifest/{frag}"' for frag in remove_frags)
    app_ls = run(["debugfs", "-R", "ls -p /app", str(vnd_img)], env=env).stdout.decode()
    strip_app_dirs = sorted(
        l.split("/")[5]
        for l in app_ls.splitlines()
        if l.startswith("/")
        and len(l.split("/")) >= 6
        and l.split("/")[5] not in (".", "..")
        and l.split("/")[5] not in KEEP_VENDOR_APP_DIRS
    )
    for adir in strip_app_dirs:
        v_cleanup.extend(_collect_rm_tree(vnd_img, f"/app/{adir}", env))
        v_cleanup.append(f'rmdir "/app/{adir}"')
    for ov in STRIP_VENDOR_OVERLAY_FILES:
        v_cleanup.append(f'rm "{ov}"')
    for rel, _, _, _, _ in vnd_files:
        v_cleanup.append(f'rm "/{rel}"')
    run_debugfs_script(vnd_img, v_cleanup, env, allow_missing=True)

    opx_chk = run(["debugfs", "-R", 'stat "/etc/opx"', str(vnd_img)], env=env, check=False)
    vcmds: List[str] = []
    if "Inode:" not in opx_chk.stdout.decode(errors="replace"):
        vcmds.append('mkdir "/etc/opx"')
    vcmds.extend(
        [
            'set_inode_field "/etc/opx" mode 040755',
            'set_inode_field "/etc/opx" uid 0',
            'set_inode_field "/etc/opx" gid 2000',
            f'ea_set -f "{vnd_ctxs[vnd_labels["etc/opx"]]}" "/etc/opx" security.selinux',
        ]
    )
    for rel, hsrc, mode_full, uid, gid in vnd_files:
        vcmds.extend(
            [
                f'write "{hsrc}" "/{rel}"',
                f'set_inode_field "/{rel}" mode {oct(mode_full).replace("0o", "0")}',
                f'set_inode_field "/{rel}" uid {uid}',
                f'set_inode_field "/{rel}" gid {gid}',
                f'ea_set -f "{vnd_ctxs[vnd_labels[rel]]}" "/{rel}" security.selinux',
            ]
        )
    run_debugfs_script(vnd_img, vcmds, env, allow_missing=False)
    run_e2fsck(vnd_img, env)
    run(["resize2fs", "-M", str(vnd_img)], env=env)
    run(["resize2fs", str(vnd_img), f"{math.ceil(vnd_img.stat().st_size / 1048576) + 16}M"], env=env)
    run(["e2fsck", "-fn", str(vnd_img)], env=env)

    # Step 3D: Bake odm.img (.965)
    print("=== [GATE 2D] Baking Stage-C odm.img (.965 odm + 64-bit abilist) ===", flush=True)
    odm_img = work / "odm.img"
    shutil.copyfile(stock_965_odm, odm_img)
    prepare_rw_ext4(odm_img, 4, env)
    ob_orig = work / "odm965_build.prop.orig"
    run(["debugfs", "-R", f'dump /etc/build.prop "{ob_orig}"', str(odm_img)], env=env)
    ob_new = work / "odm965_build.prop.stage_c"
    ob_new.write_text(patch_64bit_abilist_prop(ob_orig.read_text(), "odm"), encoding="utf-8")
    odm_labels = lookup_selinux_labels(merged_fc, "/odm", [("etc/build.prop", "f")], env)
    odm_ctxs = write_ctx_files(work / "ctx_odm", set(odm_labels.values()))
    run_debugfs_script(
        odm_img,
        [
            "rm /etc/build.prop",
            f'write "{ob_new}" /etc/build.prop',
            "set_inode_field /etc/build.prop mode 0100600",
            "set_inode_field /etc/build.prop uid 0",
            "set_inode_field /etc/build.prop gid 0",
            f'ea_set -f "{odm_ctxs[odm_labels["etc/build.prop"]]}" /etc/build.prop security.selinux',
        ],
        env,
    )
    run_e2fsck(odm_img, env)
    run(["resize2fs", "-M", str(odm_img)], env=env)
    run(["e2fsck", "-fn", str(odm_img)], env=env)

    # Gate 2E: Independent debugfs xattr + stripped-flasher + removed-artifact verification
    for absent_path in (*STRIP_VENDOR_RC_FILES, *STRIP_VENDOR_OVERLAY_FILES, *(f"/etc/vintf/manifest/{f}" for f in remove_frags), *(f"/app/{a}" for a in strip_app_dirs)):
        chk = run(["debugfs", "-R", f'stat "{absent_path}"', str(vnd_img)], env=env, check=False)
        if "Inode:" in chk.stdout.decode():
            raise RuntimeError(f"Stripped vendor artifact still present: {absent_path}")
    se_link = debugfs_stat(sys_img, "/system_ext", env)
    if se_link["type"] != "symlink" or se_link["selinux"] != sys_labels["system_ext"] or not se_link["nul_terminated"]:
        raise RuntimeError(f"Gate 2 failed on /system_ext symlink: {se_link}")
    for part, img, specs in [
        ("system", sys_img, [(f"/{r}", sys_labels[r], oct(m & 0o7777).replace("0o", "0"), u, g) for r, _, m, u, g in sys_stage_files]),
        ("vendor", vnd_img, [("/etc/opx", vnd_labels["etc/opx"], "0755", 0, 2000)] + [(f"/{r}", vnd_labels[r], oct(m & 0o7777).replace("0o", "0"), u, g) for r, _, m, u, g in vnd_files]),
        ("odm", odm_img, [("/etc/build.prop", odm_labels["etc/build.prop"], "0600", 0, 0)]),
    ]:
        for path, exp_ctx, exp_mode, exp_uid, exp_gid in specs:
            st = debugfs_stat(img, path, env)
            if not (st["selinux"] == exp_ctx and st["nul_terminated"] and st["mode_oct"] == exp_mode and st["uid"] == exp_uid and st["gid"] == exp_gid):
                raise RuntimeError(f"Gate 2 failed on {part}:{path}: got {st}, want {exp_ctx} {exp_mode} {exp_uid}:{exp_gid}")

    # Gate 6: Real AOSP checkvintf --check-compat against .965 IKCONFIG
    print("=== [GATE 6] Real AOSP checkvintf --check-compat ===", flush=True)
    with tempfile.TemporaryDirectory(prefix="aosp_xr_vintf_") as td:
        vroot = Path(td) / "root"
        for sub in ("system/etc", "system_ext/etc", "product/etc", "vendor/etc", "odm/etc", "apex"):
            (vroot / sub).mkdir(parents=True, exist_ok=True)
        run(["debugfs", "-R", f'rdump /system/etc/vintf "{vroot / "system/etc"}"', str(sys_img)], env=env)
        run(["debugfs", "-R", f'rdump /system/system_ext/etc/vintf "{vroot / "system_ext/etc"}"', str(sys_img)], env=env)
        run(["debugfs", "-R", f'rdump /etc/vintf "{vroot / "product/etc"}"', str(prod_img)], env=env)
        run(["debugfs", "-R", f'rdump /etc/vintf "{vroot / "vendor/etc"}"', str(vnd_img)], env=env)
        run(["debugfs", "-R", f'rdump /etc/vintf "{vroot / "odm/etc"}"', str(odm_img)], env=env)
        (vroot / "apex/apex-info-list.xml").write_text('<?xml version="1.0" encoding="utf-8"?>\n<apex-info-list></apex-info-list>\n')

        ikcfg = Path(td) / "kernel.config"
        ik_lines, kver = extract_ikconfig_from_boot(stock_965_boot, ikcfg)
        cp = run(
            [
                "checkvintf",
                "--check-compat",
                "--dirmap",
                f"/system:{vroot / 'system'}",
                "--dirmap",
                f"/system_ext:{vroot / 'system_ext'}",
                "--dirmap",
                f"/product:{vroot / 'product'}",
                "--dirmap",
                f"/vendor:{vroot / 'vendor'}",
                "--dirmap",
                f"/odm:{vroot / 'odm'}",
                "--dirmap",
                f"/apex:{vroot / 'apex'}",
                "--kernel",
                f"{kver}:{ikcfg}",
                "-D",
                "ro.boot.product.vendor.sku=",
                "-D",
                "ro.product.first_api_level=29",
                "-D",
                "ro.vndk.version=30",
                "-D",
                "apex.all.ready=true",
            ],
            env=env,
            check=False,
        )
        v_out = cp.stdout.decode(errors="replace")
        v_err = cp.stderr.decode(errors="replace")
        (out_dir / "gate6_checkvintf.txt").write_text(f"RC={cp.returncode}\n--- STDOUT ---\n{v_out}\n--- STDERR ---\n{v_err}\n")
        if cp.returncode != 0 or "COMPATIBLE" not in v_out or "INCOMPATIBLE" in v_out:
            raise RuntimeError(f"Gate 6 checkvintf FAILED rc={cp.returncode}:\n{v_out}\n{v_err}")

    # Gate 3: Sign system, product, vendor, odm with AVB FEC=2 hashtree footers + vbmeta_system.img
    print("=== [GATE 3] Adding AVB FEC=2 hashtree footers + vbmeta_system.img ===", flush=True)
    signed: Dict[str, Path] = {}
    for pname, src in (("system", sys_img), ("product", prod_img), ("vendor", vnd_img), ("odm", odm_img)):
        dst = out_dir / f"{pname}.img"
        shutil.move(str(src), str(dst))
        cmd = [
            "avbtool",
            "add_hashtree_footer",
            "--image",
            str(dst),
            "--partition_name",
            pname,
            "--partition_size",
            "0",
            "--algorithm",
            "SHA256_RSA4096",
            "--key",
            str(avb_key_pem),
            "--hash_algorithm",
            "sha256",
            "--fec_num_roots",
            "2",
            "--rollback_index",
            "0",
        ]
        for k, v in AVB_PARTITION_PROPS[pname]:
            cmd.extend(["--prop", f"{k}:{v}"])
        run(cmd, env=env)
        run(["avbtool", "verify_image", "--image", str(dst), "--key", str(pub_pem)], env=env)
        info_out = run(["avbtool", "info_image", "--image", str(dst)], env=env).stdout.decode(errors="replace")
        if not re.search(r"FEC num roots:\s+2\b", info_out):
            raise RuntimeError(f"Gate 3 AVB FEC=2 missing in {pname}.img info_image")
        for k, v in AVB_PARTITION_PROPS[pname]:
            if not re.search(rf"Prop:\s+{re.escape(k)}\s+->\s+'{re.escape(v)}'", info_out):
                raise RuntimeError(f"Gate 3 AVB prop {k}={v} missing in {pname}.img")
        signed[pname] = dst

    vbmeta_sys = out_dir / "vbmeta_system.img"
    run(
        [
            "avbtool",
            "make_vbmeta_image",
            "--output",
            str(vbmeta_sys),
            "--algorithm",
            "SHA256_RSA4096",
            "--key",
            str(avb_key_pem),
            "--rollback_index",
            str(STOCK_VBMETA_SYSTEM_ROLLBACK),
            "--include_descriptors_from_image",
            str(signed["system"]),
            "--include_descriptors_from_image",
            str(signed["product"]),
            "--padding_size",
            "4096",
        ],
        env=env,
    )
    run(["avbtool", "verify_image", "--image", str(vbmeta_sys), "--key", str(pub_pem)], env=env)
    signed["vbmeta_system"] = vbmeta_sys

    slot_total = sum(signed[k].stat().st_size for k in ("system", "product", "vendor", "odm"))
    if slot_total > SLOT_GROUP_MAX_SIZE:
        raise RuntimeError(f"Dynamic partition total {slot_total} exceeds slot group max {SLOT_GROUP_MAX_SIZE}")

    source_commit, source_dirty = _git_provenance(Path(__file__).resolve().parents[2])
    primary_sdk_in = args.sdk_zip.expanduser().resolve() if args.sdk_zip else args.gxr_super_img.expanduser().resolve()
    input_hashes: Dict[str, str] = {
        "sdk_input": sha256_file(primary_sdk_in),
        "vendor_965": sha256_file(stock_965_vendor),
        "odm_965": sha256_file(stock_965_odm),
        "sysext_965": sha256_file(stock_965_sysext),
        "boot_965": sha256_file(stock_965_boot),
        "android_jar": sha256_file(android_jar),
        "stock_vendor_sepolicy_cil": sha256_file(se_dir / "05_vendor_orig.cil"),
        "avb_pubkey": sha256_file(avb_key_pub),
    }
    if args.vndk29_apex:
        input_hashes["vndk29_apex"] = sha256_file(args.vndk29_apex.expanduser().resolve())

    manifest = {
        "builder": "bake_aosp_xr_partitions.py",
        "source_commit": source_commit,
        "source_dirty": source_dirty,
        "slot_agnostic": True,
        "input_sha256": input_hashes,
        "avb_pubkey_relpath": os.path.relpath(avb_key_pub, out_dir) if out_dir in avb_key_pub.parents else avb_key_pub.name,
        "downstream_vbmeta_note": "Top-level vbmeta.img must chain/include boot, vendor, odm, dsp, modem, dtbo, recovery, and vbmeta_system.",
        "vndk30_apex": vndk30_meta,
        "sdk_ramdisk_assets": ramdisk_assets,
        "gate1_selinux": {
            "status": "PASS_VENDOR_ZERO_ALLOW_VIOLATIONS",
            "stripped_vendor_neverallow_lines": stripped_count,
            "optional_partition_sepolicy_present": optional_se_status,
            **strict_audit,
            "vendor_property_contexts_duplicates": len(dup_pc),
            "sepolicy_bin_bytes": sepol_bin.stat().st_size,
            "sepolicy_bin_sha256": sha256_file(sepol_bin),
            "checkfc": "PASS",
        },
        "gate2_ext4_xattrs": {
            "status": "PASS",
            "stripped_flasher_rcs": list(STRIP_VENDOR_RC_FILES),
            "kept_vintf_fragments": kept_frags,
            "removed_vintf_fragments": remove_frags,
            "km3_support_libs_staged": bool(km3_stage),
        },
        "gate6_checkvintf": {
            "status": "PASS",
            "verdict": "COMPATIBLE",
            "kernel_version": kver,
            "kernel_ikconfig_lines": ik_lines,
        },
        "signed_partitions": {
            k: {"relpath": p.name, "bytes": p.stat().st_size, "sha256": sha256_file(p)} for k, p in signed.items()
        },
        "slot_geometry": {
            "dynamic_total_bytes": slot_total,
            "slot_group_max_bytes": SLOT_GROUP_MAX_SIZE,
            "headroom_mib": round((SLOT_GROUP_MAX_SIZE - slot_total) / 1048576.0, 2),
        },
    }
    (out_dir / "partitions_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    shutil.rmtree(work)
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
