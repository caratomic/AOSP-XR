# AOSP-XR — Android XR 14 on HTC VIVE XR Elite (`kona`)

Independent open-source port bringing full **Android XR 14 (`34_r04`)** to unlocked **HTC VIVE XR Elite** (Snapdragon XR2 Gen 1 / SM8250) hardware at a **locked 90.0 Hz (`3840×1920`)**, with native **6DoF SLAM**, **full-color ISP passthrough**, **OpenXR** (e.g., VRChat), and **Google's Android XR app suite** (e.g., Google Maps XR) — running under **SELinux Enforcing** with **dual-slot A/B coexistence** alongside stock VIVE OS.

> **Bring-Your-Own-Inputs (Zero Proprietary Redistribution):** This repository contains **zero** copyrighted Google, HTC, or Qualcomm firmware binaries, APKs, or private keys. Every image is assembled cleanly on your own machine from your own official inputs using `aosp_xr_build.py`.

---

## What Works & Is Stable Today (Verified on Real Hardware)

| Subsystem | Live Hardware Status |
| :--- | :--- |
| **Display & Graphics** | Upright **`3840×1920` @ locked `90.00 Hz`** (`11.1 ms` VSync pacing, zero visible lag), Adreno 650 (`V@0734.0`), native Qualcomm UBWC, automatic QTI DCVS / `post_boot` tuning. |
| **6DoF SLAM & Controllers** | Stock-faithful Horus 4-layer SLAM (`vive_horus_daemon`) with SQLite map guard and `init` respawn recovery, optical/IR controller tracking (`vive_ctrl_bridge`), and `106 Hz` 26-joint stereo hand tracking. |
| **Passthrough & Boundaries** | Full-color hardware-ISP stereo passthrough (Spectra 480), multi-room floor/plane/boundary detection (`libhtc_scene_planes_client.so`, `libhtc_map_annotations_client.so`, `libhtc_spaces_client.so`), and Quick Settings boundary UI. |
| **OpenXR & Google XR Apps** | Full native **OpenXR** (`libopenxr_android.so` + `libopenxr.google.so`) supporting native VR/MR apps (such as **VRChat**) alongside **Google's Android XR suite** (such as **Google Maps XR**) and spatial 2D Android apps. |
| **Security & Verified Boot** | **`SELinux=Enforcing`** (`0` vendor neverallow violations, `checkvintf COMPATIBLE`), per-user **RSA-4096 AVB 2.0** signing across all 9 verified partitions, and native Android XR pattern/PIN lockscreen via software **Keymaster 4.1 + Gatekeeper 1.0**. |
| **Power, Audio & Connectivity** | Working face-sensor proximity suspend/resume (UCS148C1 wear MultiHAL SubHAL + don/doff RRO), active `thermal-engine` fan control, rear battery cradle telemetry (`htc_cradle_battery`), Wi-Fi, Bluetooth 5.2/BLE, and stereo `.965` Audio 6.0 HAL (`adsprpcd audiopd`, VoIP routing, speaker DRC). |
| **Dual-Slot A/B Safety** | **Slot-agnostic (`_a` or `_b`)** installer targets the **inactive** slot by default, preserving working stock VIVE OS `.738` intact on the opposite slot as a clean hardware recovery net. |

### Known Limitations & Prerequisites

- **Unlocked bootloader on `.738` firmware required:** HTC VIVE OS 2.0+ firmware locks the bootloader; **never** flash bootloader/TrustZone partitions (`abl`, `xbl`, `tz`, `keymaster`, `devinfo`, `persist`, `htc_mfg`, `misc`, `dtbo`, `recovery`) or accept a 2.0 OTA on stock `.738`.
- **Storage encryption:** Persistent `/data` (`aosp_xr_data`) and `/metadata` (`aosp_xr_meta`) run as unencrypted ext4 protected by PID-1's fail-closed superblock/label guard (`aosp_ext4_guard.h`) so stock encrypted F2FS `userdata` is never accidentally corrupted.
- **Eye-tracking biometrics:** Not implemented (open community area for headsets equipped with the VIVE Full Face / Eye Tracker module).

---

## Architecture Split (`aosp` vs `vive`)

The codebase separates cross-headset reusable Android XR plumbing from VIVE XR Elite hardware integration so the OS spine can be reused on other Snapdragon XR headsets:

- **Reusable Android XR OS/ROM spine (`aosp`):**
  - Freestanding Stage-C PID 1 first-stage/overlay init (`experiments/aosp-stage-c-init/src/aosp_stage_c_init.c`) and fail-closed ext4 guard (`aosp_ext4_guard.h`).
  - Authenticated on-demand AVB boot-success gate (`aosp_boot_success_gate.c`) and display boot-mode handoff (`display_boot_mode.c`).
  - Software Keymaster 4.1 / Gatekeeper lockscreen support, virtual Camera2 HAL3 (`aosp_camera_provider.cpp`), and proximity don/doff RRO (`AospXrDonDoffOverlay.apk`).
  - Unified bring-your-own-inputs builder, AVB kit signer, Docker hosttools image, and slot-agnostic USB installer (`experiments/aosp-stage-c-init/aosp_xr_build.py`, `Dockerfile.hosttools`).
- **HTC VIVE XR Elite hardware layer (`vive`):**
  - Unified Horus/Lambda 6DoF SLAM, hand-tracking, and ISP passthrough daemon (`vive_horus_daemon.cpp`).
  - 64-bit HIDL Audio 6.0 wrapper (`vive_audio_hal_64_v6.c`), optics/IPD/BT-UART/DSP init (`vive_optics_init.c`), and bare-metal `.965` FDT/XPU relay (`experiments/foundation-965-stage-c/relay_cfg/`).
  - Controller RF bridge (`experiments/vive-controller/`), boundary/floor/spaces OpenPX clients (`experiments/vive-boundary-perception/`), boundary Quick Settings & calibration UI (`experiments/vive-boundary-ui/`), UCS148C1 wear sensor SubHAL (`sensors_vive_wear.cpp`), thermal zone mapper (`thermal_launcher.cpp`), and rear battery cradle daemon (`htc_cradle_battery`).

---

## Bring-Your-Own-Inputs Build & Install Workflow

**New here?** Follow the complete step-by-step **[Installation & Stock `.738` Partition Dump Guide](docs/INSTALL.md)** and grab the zero-proprietary Apache-2.0 precompiled indie kit from **[Releases](https://github.com/caratomic/AOSP-XR/releases)**.

Every stage is driven through `experiments/aosp-stage-c-init/aosp_xr_build.py`:

```bash
# 1. Authenticate & reconstruct allowlisted HTC .965 OS partitions offline (never extracts bootchain/TZ)
python3 experiments/aosp-stage-c-init/aosp_xr_build.py ota ...

# 2. Bake system, product, vendor, odm, vbmeta_system + 4K-aligned com.android.vndk.v30.apex
#    Generates a fresh per-user RSA-4096 AVB keypair and runs SELinux/VINTF/AVB gates
python3 experiments/aosp-stage-c-init/aosp_xr_build.py partitions --generate-avb-key ...

# 3. Extract & deterministically patch upstream .965 / 34_r04 files locally alongside the Apache-2.0 indie kit
python3 experiments/aosp-stage-c-init/aosp_xr_build.py prepare-config ...

# 4. Assemble deterministic slot-agnostic Stage-C boot.img from scratch
#    Auto-extracts stock .738 first_stage_init + GSI pubkeys directly from --boot-738
python3 experiments/aosp-stage-c-init/aosp_xr_build.py boot build --guard-abl-xpu-region --authorize-live-gates ...

# 5. Sign boot.img with authenticated delivery/startup props, build top-level vbmeta.img,
#    and verify the full 9-image AVB chain offline
python3 experiments/aosp-stage-c-init/aosp_xr_build.py sign-kit ...

# 6. Preview flash plan (zero device contact), then flash inactive slot on native USB host
python3 experiments/aosp-stage-c-init/aosp_xr_build.py install --dry-run ...
python3 experiments/aosp-stage-c-init/aosp_xr_build.py install --execute --mark-successful ...
# (Add --format-fresh-userdata explicitly for a destructive first-time clean userdata format)
```

---

## Verification & Clean Indie Export

- **Unit tests (offline, zero device contact):**
  `python3 -m unittest discover -s experiments/aosp-stage-c-init -p 'test_*.py'`
- **Archive integrity check:**
  `python3 -B tools/verify_source_archive.py --strict`
- **Standalone zero-brand indie export:**
  `python3 -B tools/export_indie_release.py --out /tmp/aosp-xr-indie-release`

Firmware images, proprietary APKs, private signing keys, personal calibration, host ADB authorization keys, and raw device dumps are strictly external user inputs and are never included in this repository.
