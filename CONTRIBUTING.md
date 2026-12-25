# Contributing to AOSP-XR

Welcome! AOSP-XR is an Apache-2.0 community project bringing native, 90 Hz Android XR to unlocked standalone XR headsets via a clean **Bring-Your-Own-Inputs** architecture.

## Core Principles

1. **Zero Proprietary Redistribution:** Never commit Google/HTC/Qualcomm firmware images, APKs, proprietary blobs, private signing keys, host ADB keys (`adbkey*`), personal calibration dumps, or device serial numbers.
2. **Keep `aosp` vs. Hardware Layers Cleanly Split:**
   - Put cross-headset reusable Android XR OS/ROM plumbing under `experiments/aosp-stage-c-init/` (`aosp` prefix).
   - Put headset-specific HALs, tracking daemons, optics, and thermal/battery bridges under headset-scoped directories (e.g. `vive` for HTC VIVE XR Elite, or a new device directory for other headsets).
3. **Never Risk Bricking Users' Bootloaders:**
   - Never add code that flashes `abl`, `xbl`, `tz`, `keymaster`, `devinfo`, `persist`, `htc_mfg`, `misc`, `dtbo`, or `recovery`.
   - Keep `aosp_xr_install.py` targeting the **inactive** slot by default and never wipe `/data` automatically.
4. **Distinguish Offline Verification from Live Hardware Results:** Clearly label PRs with what was verified offline (unit tests / CI) versus observed live on physical hardware (including slot suffix, SELinux mode, refresh rate, and thermals).

## Running Offline Tests Locally

```bash
# Python builder, baker, OTA extractor, and installer suites (zero device contact)
python3 -m unittest discover -s experiments/aosp-stage-c-init -p 'test_*.py'

# C++ thermal launcher host unit test
g++ -std=c++17 -Wall -Wextra -Werror experiments/foundation-965-camera-stability/test_thermal_launcher.cpp -o /tmp/test_thermal_launcher && /tmp/test_thermal_launcher
```

## Community Roadmap & Good First Issues

Looking for a high-impact way to contribute? Here are open community tracks:

- **New Headset Ports:** Reuse the `aosp` Stage-C PID-1 spine + `aosp_xr_build.py` architecture on other unlocked Snapdragon XR headsets (e.g., Quest, Lynx R1, Pico).
- **Android XR 15 / 16 Rebase:** Track newer Google Android XR system images (`build_clean_boot.py` already supports AOSP 15+ `libavb/sha/sha256_impl.c`).
- **Eye-Tracking Biometrics & Face Tracking:** Integrate VIVE Full Face / Eye Tracker hardware modules as optional community features.
- **Prebuilt Host-Tools Container (`Dockerfile.hosttools`):** Automated GHCR publishing and macOS/Windows-WSL UX polish for zero-friction local builds.
- **OpenXR & App Compatibility Reports:** Share verified app test reports and performance notes in GitHub Discussions.

By submitting a pull request, you agree that your contributions are licensed under the **Apache License, Version 2.0** (see `LICENSE`).
