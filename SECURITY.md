# Security Policy & Threat Model

## Scope & Honest Security Posture

AOSP-XR is an independent open-source community port for developer-unlocked XR headsets. Users and contributors should understand its exact security boundaries before installing:

1. **Unlocked Bootloader Required:** Installing AOSP-XR requires an unlocked bootloader on `.508` or `.738` HTC VIVE XR Elite firmware. Never flash bootloader or TrustZone partitions (`abl`, `xbl`, `tz`, `keymaster`, `devinfo`, `persist`, `htc_mfg`, `misc`, `dtbo`, `recovery`) and never accept a VIVE OS 2.0 OTA on stock `.738` (which permanently re-locks the bootloader).
2. **Per-User AVB 2.0 Signing & SELinux Enforcing:** Every local build generates a fresh per-user RSA-4096 AVB keypair (`aosp_xr_build.py partitions --generate-avb-key`), signs all verified partitions, pins that user key into `vive_optics_init`, and runs Android XR under `SELinux=Enforcing` (`0` vendor neverallow violations).
3. **Software Keymaster 4.1 & Gatekeeper (Development Lockscreen Model):** Because stock `.738` TrustZone Keymaster rejects Android 14 KM4.1/KeyMint parameters, lockscreen pattern/PIN enrollment and keystore operations use a software Keymaster 4.1 + Gatekeeper implementation rather than hardware-backed TEE attestation. Treat device lockscreen protection as convenience/developer-grade rather than hardware-backed tamper resistance.
4. **Unencrypted Persistent `/data` with Fail-Closed Guard:** Persistent `/data` (`aosp_xr_data`) and `/metadata` (`aosp_xr_meta`) run as unencrypted ext4 protected by `aosp_ext4_guard.h` in PID 1 so stock encrypted F2FS `userdata` is never accidentally mounted or corrupted.
5. **No Shared Keys or Telemetry:** Never commit private signing keys, `~/.android/adbkey*`, calibration dumps, or device identifiers to pull requests or issues.

## Reporting a Vulnerability

Please report security issues privately via **GitHub Security Advisories** on `github.com/caratomic/AOSP-XR` rather than opening a public issue. Include reproduction steps, affected component (`aosp` OS spine vs. `vive` hardware layer), and whether the issue was observed offline or on hardware.
