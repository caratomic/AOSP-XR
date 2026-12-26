# Installing AOSP-XR on HTC VIVE XR Elite (`kona`)

This guide walks you end-to-end from an unlocked stock HTC VIVE XR Elite (`1.0.999.738` or `1.0.999.508`) to running **Android XR 14 (`34_r04`) at 90 Hz** with SELinux Enforcing and dual-slot A/B coexistence alongside stock VIVE OS.

> **Bring-Your-Own-Inputs (Zero Proprietary Redistribution):** Neither this repository nor the `v0.1.1` release tarball contains any Google, HTC, or Qualcomm firmware binaries, APKs, or private signing keys. Every proprietary file is extracted and deterministically patched locally on your own machine from your own headset backup, HTC's signed OTA, and Google's official Android XR SDK image.

---

## Before You Start — Safety & Requirements

1. **Unlocked bootloader on `.738` (or `.508`) required:**
   - Check in bootloader (`adb reboot bootloader`):
     ```bash
     fastboot getvar unlocked        # must be: yes
     fastboot getvar current-slot    # notes your stock slot: a or b
     ```
   - **NEVER accept an official HTC VIVE OS 2.0+ OTA on the headset** — HTC 2.0 firmware locks the bootloader.
   - **NEVER flash bootloader, TrustZone, Keymaster, DTBO, recovery, or calibration partitions** (`abl`, `xbl`, `tz`, `keymaster`, `devinfo`, `persist`, `htc_mfg`, `misc`, `dtbo`, `recovery`). Both `ota` and `install` enforce a hard allowlist/denylist and refuse these partitions automatically.
2. **Dual-slot A/B safety net:**
   - `aosp_xr_build.py install` targets your **inactive** slot by default (`_b` if stock is on `_a`, or `_a` if stock is on `_b`), preserving your stock VIVE OS slot untouched.
3. **Storage & `userdata` note:**
   - Stock VIVE OS uses encrypted F2FS on `userdata`, whereas AOSP-XR Stage-C mounts unencrypted ext4 labeled `aosp_xr_data` / `aosp_xr_meta` (enforced by PID 1's `aosp_ext4_guard.h`).
   - Passing `--format-fresh-userdata` on your first install formats `metadata` and `userdata` cleanly for AOSP-XR — **back up anything you want to keep from stock VIVE OS first!**

---

## Step 0 — Gather Prerequisites & Official Inputs

Create a clean working directory on a Linux x86_64 machine (recommended; ~35 GB free disk space):

```bash
mkdir -p ~/aosp-xr-work/{stock-738,ota,htc-965,inputs,out}
cd ~/aosp-xr-work
git clone https://github.com/caratomic/AOSP-XR.git
```

### Required Host Tools
- **Native USB host (Linux / macOS / Windows):** `adb` and modern **`fastboot >= 33.0.0`** (from official Android SDK Platform-Tools), plus `python3 >= 3.10`.
- **Offline image builder (Linux x86_64 or `experiments/aosp-stage-c-init/Dockerfile.hosttools`):**
  - System packages: `e2fsprogs` (`debugfs`, `mke2fs`, `resize2fs`, `e2fsck`), `device-tree-compiler` (`dtc`, `fdtoverlay`), `openssl`, `secilc`, `apksigner`, `zipalign`, `lz4`, `unzip`, `python3`.
  - Android NDK r26+ (for ARM64 `clang`, `ld.lld`, `llvm-readelf`, `llvm-objdump`, `llvm-nm`, and sysroot) + AOSP `external/avb/libavb` C sources.
  - AOSP hosttools on `PATH` (or passed via `--hosttools-dir`): `avbtool`, `lpunpack`, `e2fsdroid`, `apexer`, `deapexer`, `checkfc`, `checkvintf`, `img2simg`.
  - For `ota reconstruct` (bsdiff/puffin + Reed-Solomon FEC): `aosp-delta-patch` and `aosp-fec-encode` (or AOSP `payload_dumper` / `update_engine` host tools — see Step 2).

### Required Inputs You Supply Locally
1. **Google Android XR 14 preview SDK zip (`34_r04`):**
   - Place `xr-preview-arm64-v8a-playstore-34_r04.zip` in `~/aosp-xr-work/inputs/`.
   - Locate your Android SDK API 34 `android.jar` (e.g. `~/Android/Sdk/platforms/android-34/android.jar`).
2. **Precompiled 100% Apache-2.0 Indie Kit (`v0.1.1`):**
   - Download `aosp-xr-v0.1.1-vive-xr-elite-indie-kit.tar.gz` and `SHA256SUMS.txt` from the [v0.1.1 GitHub Release](https://github.com/caratomic/AOSP-XR/releases/tag/v0.1.1), verify, and unpack:
     ```bash
     cd ~/aosp-xr-work/inputs
     sha256sum -c SHA256SUMS.txt
     tar -xzf aosp-xr-v0.1.1-vive-xr-elite-indie-kit.tar.gz
     # Unpacks ./aosp-xr-v0.1.1-vive-xr-elite-indie-kit/{tree,crt}/
     ```
3. **Your ADB public key:**
   - Usually `~/.android/adbkey.pub` (generated automatically the first time you run `adb start-server`).

---

## Step 1 — Dump Stock `.738` (or `.508`) Partitions Non-Destructively

To reconstruct the `.965` OS partitions offline (and to provide read-only AVB anchors for your untouched `dtbo` and `recovery` partitions), you need **8 raw `.738` partition images** in `~/aosp-xr-work/stock-738/`:

- **5 static partitions:** `boot.img`, `dtbo.img`, `recovery.img`, `dsp.img`, `modem.img`
- **3 logical partitions (inside `super`):** `vendor.img`, `odm.img`, `system_ext.img`

> **How to get temporary root read access without modifying stock firmware:**
> Fastboot on VIVE XR Elite does not support `fastboot fetch`, so you read block devices over USB ADB using temporary RAM-only root access:
> - **Option A (Recommended — RAM-only `fastboot boot`):** Boot a temporary root-enabled recovery or Magisk-patched `.738` boot image **in RAM only** with `fastboot boot <temp-root-or-recovery.img>` (**NEVER** `fastboot flash`!). Rebooting returns the headset to 100% untouched stock `.738`.
> - **Option B (Existing `su` / `adb root` on `.738`):** If your `.738` install already has `adb root` or `su`, run the commands below directly (prefix `dd` with `su -c` if using Magisk `su`).

### 1A. Check Your Active Slot & Dump the 5 Static Partitions

Stream each partition directly over USB to your host so you never run out of headset storage:

```bash
cd ~/aosp-xr-work/stock-738

# Confirm active slot suffix (_a or _b)
SLOT=$(adb shell getprop ro.boot.slot_suffix | tr -d '\r')
echo "Active stock slot suffix: ${SLOT}"

# If using adb root (skip if using su -c):
adb root && adb wait-for-device

for part in boot dtbo recovery dsp modem; do
  echo "Dumping ${part}${SLOT}..."
  adb exec-out "dd if=/dev/block/by-name/${part}${SLOT} bs=4M 2>/dev/null" > "${part}.img"
done
```

*(If your temporary environment uses `su` instead of `adb root`, replace `"dd ..."` with `"su -c 'dd if=/dev/block/by-name/${part}${SLOT} bs=4M 2>/dev/null'"`.)*

### 1B. Dump the 3 Logical Partitions (`vendor`, `odm`, `system_ext`)

Check whether the dynamic partition device-mapper nodes are already active under `/dev/block/mapper/`:

```bash
adb shell "ls -la /dev/block/mapper/vendor${SLOT} /dev/block/mapper/odm${SLOT} /dev/block/mapper/system_ext${SLOT}"
```

- **Fast path (recommended — if `/dev/block/mapper/*` exists):**
  ```bash
  for part in vendor odm system_ext; do
    echo "Dumping logical ${part}${SLOT}..."
    adb exec-out "dd if=/dev/block/mapper/${part}${SLOT} bs=4M 2>/dev/null" > "${part}.img"
  done
  ```
- **Fallback (if running in a minimal recovery where `/dev/block/mapper/` is not populated):**
  Dump `super` once and unpack your active slot's logical partitions locally with `lpunpack`:
  ```bash
  adb exec-out "dd if=/dev/block/by-name/super bs=4M 2>/dev/null" > super.img
  SLOT_NUM=$([ "$SLOT" = "_b" ] && echo 1 || echo 0)
  lpunpack --slot="${SLOT_NUM}" super.img ./super-unpacked/
  mv "./super-unpacked/vendor${SLOT}.img" ./vendor.img
  mv "./super-unpacked/odm${SLOT}.img" ./odm.img
  mv "./super-unpacked/system_ext${SLOT}.img" ./system_ext.img
  rm -rf ./super-unpacked super.img
  ```

Verify all 8 files are non-zero before continuing:

```bash
ls -lh ~/aosp-xr-work/stock-738/{boot,dtbo,recovery,dsp,modem,vendor,odm,system_ext}.img
```

> **Back up `~/aosp-xr-work/stock-738/` somewhere safe!** Keep `boot.img`, `dtbo.img`, and `recovery.img` untouched — they are required in Steps 5–6 and serve as your recovery baseline.

---

## Step 2 — Reconstruct `.965` OS Partitions Offline (`ota`)

Download and cryptographically verify HTC's official signed OTA zip (pinned SHA-256 + Android CMS DER signature check against HTC's release key):

```bash
cd ~/aosp-xr-work/AOSP-XR

# If your headset is on .738 (most users):
python3 experiments/aosp-stage-c-init/aosp_xr_build.py ota download \
  --which 738-to-965 \
  --out-dir ~/aosp-xr-work/ota

# If you already downloaded the HTC OTA zip yourself, inspect & authenticate it first:
python3 experiments/aosp-stage-c-init/aosp_xr_build.py ota inspect \
  --ota ~/aosp-xr-work/ota/INC_EYA_DEV0004_1.0.999.738-2.0.999.965-release113e4riqt4n4oluz.zip
```

Now reconstruct **only** the 7 allowlisted OS partitions (`boot`, `dtbo`, `vendor`, `odm`, `system_ext`, `dsp`, `modem`) offline into `~/aosp-xr-work/htc-965/`:

```bash
python3 experiments/aosp-stage-c-init/aosp_xr_build.py ota reconstruct \
  --ota ~/aosp-xr-work/ota/INC_EYA_DEV0004_1.0.999.738-2.0.999.965-release113e4riqt4n4oluz.zip \
  --source-dir ~/aosp-xr-work/stock-738 \
  --out-dir ~/aosp-xr-work/htc-965 \
  --patch-bin "$(which aosp-delta-patch)" \
  --fec-bin "$(which aosp-fec-encode)" \
  --avbtool-py "$(which avbtool)"
```

*(Starting from **`.508`**? Pass `--which both` to `ota download`, reconstruct `.508 -> .738` into `~/aosp-xr-work/stock-738` first, then run the `.738 -> .965` command above. Note that your physical `dtbo` and `recovery` anchors in Steps 5–6 must always match what is actually on your headset's target slot!)*

---

## Step 3 — Bake & Verify Android XR 14 Partitions (`partitions`)

This offline stage generates your fresh per-user **RSA-4096 AVB keypair**, builds a 4K-aligned `com.android.vndk.v30.apex`, bakes `system.img`, `product.img`, `vendor.img`, `odm.img`, and `vbmeta_system.img`, and enforces **SELinux 30.0** (`0` vendor neverallow violations), **ext4/xattr**, **AVB FEC=2**, and **`checkvintf COMPATIBLE`** gates:

```bash
python3 experiments/aosp-stage-c-init/aosp_xr_build.py partitions \
  --sdk-zip ~/aosp-xr-work/inputs/xr-preview-arm64-v8a-playstore-34_r04.zip \
  --htc-965-dir ~/aosp-xr-work/htc-965 \
  --generate-avb-key \
  --android-jar ~/Android/Sdk/platforms/android-34/android.jar \
  --out-dir ~/aosp-xr-work/out/partitions
```

Record the 4K-aligned `com.android.vndk.v30.apex` offset and size printed in `partitions_manifest.json` (used in Step 5):

```bash
VNDK_OFFSET=$(python3 -c 'import json, os; m=json.load(open(os.path.expanduser("~/aosp-xr-work/out/partitions/partitions_manifest.json"))); print(m["vndk30_apex"]["payload_offset"])')
VNDK_SIZE=$(python3 -c 'import json, os; m=json.load(open(os.path.expanduser("~/aosp-xr-work/out/partitions/partitions_manifest.json"))); print(m["vndk30_apex"]["payload_size"])')
echo "VNDK-30 payload_offset=${VNDK_OFFSET} payload_size=${VNDK_SIZE}"
```

---

## Step 4 — Prepare Your Verified Config Tree Locally (`prepare-config`)

Combine the unpacked Apache-2.0 indie kit with your `.965` and `34_r04` images. `prepare-config` extracts all upstream binaries/configs locally, checks every source SHA-256, applies the deterministic byte/text patches from `config_patch_spec.json`, verifies every target SHA-256, and writes `tree/` + `config_manifest.json`:

```bash
python3 experiments/aosp-stage-c-init/aosp_xr_build.py prepare-config \
  --indie-kit-dir ~/aosp-xr-work/inputs/aosp-xr-v0.1.1-vive-xr-elite-indie-kit \
  --htc-965-dir ~/aosp-xr-work/htc-965 \
  --sdk-zip ~/aosp-xr-work/inputs/xr-preview-arm64-v8a-playstore-34_r04.zip \
  --out-dir ~/aosp-xr-work/out/prepared-config
```

---

## Step 5 — Build Slot-Agnostic `boot.img` & Sign Full 9-Image Kit (`boot` + `sign-kit`)

Set paths to your Android NDK toolchain/sysroot and AOSP `libavb` C sources, then assemble your deterministic Stage-C `boot.img` (automatically extracting `.738` `first_stage_init` + GSI pubkeys from `--boot-738` and compiling `vive_optics_init` freshly pinning **your** AVB public key):

```bash
NDK_PREBUILT=/path/to/android-ndk/toolchains/llvm/prebuilt/linux-x86_64
LIBAVB_DIR=/path/to/aosp/external/avb/libavb

python3 experiments/aosp-stage-c-init/aosp_xr_build.py boot build \
  --boot-965 ~/aosp-xr-work/htc-965/boot.img \
  --dtbo-965 ~/aosp-xr-work/htc-965/dtbo.img \
  --boot-738 ~/aosp-xr-work/stock-738/boot.img \
  --guard-abl-xpu-region \
  --authorize-live-gates \
  --config-tree ~/aosp-xr-work/out/prepared-config/tree \
  --config-manifest ~/aosp-xr-work/out/prepared-config/config_manifest.json \
  --avb-pubkey ~/aosp-xr-work/out/partitions/keys/aosp_xr_avb.avbpubkey \
  --libavb-dir "${LIBAVB_DIR}" \
  --crt-dir ~/aosp-xr-work/out/prepared-config/crt \
  --adb-pubkey ~/.android/adbkey.pub \
  --vndk30-offset "${VNDK_OFFSET}" \
  --vndk30-size "${VNDK_SIZE}" \
  --toolchain-dir "${NDK_PREBUILT}/bin" \
  --sysroot "${NDK_PREBUILT}/sysroot" \
  --out ~/aosp-xr-work/out/boot
```

Now sign `boot.img` with the authenticated `aosp.boot_delivery=slot_installed` and `aosp.boot_startup_sha256` properties, generate top-level `vbmeta.img`, and run the offline **9-image recursive AVB verification**:

```bash
python3 experiments/aosp-stage-c-init/aosp_xr_build.py sign-kit \
  --boot-img ~/aosp-xr-work/out/boot/boot_clean_live_RAM.img \
  --startup-rc ~/aosp-xr-work/out/prepared-config/tree/startup.rc \
  --partitions-dir ~/aosp-xr-work/out/partitions \
  --dsp-965 ~/aosp-xr-work/htc-965/dsp.img \
  --modem-965 ~/aosp-xr-work/htc-965/modem.img \
  --anchor-dtbo ~/aosp-xr-work/stock-738/dtbo.img \
  --anchor-recovery ~/aosp-xr-work/stock-738/recovery.img \
  --avb-key ~/aosp-xr-work/out/partitions/keys/aosp_xr_avb.pem \
  --avb-pubkey ~/aosp-xr-work/out/partitions/keys/aosp_xr_avb.avbpubkey \
  --avb-pub-pem ~/aosp-xr-work/out/partitions/aosp_xr_avb.pub.pem \
  --out-dir ~/aosp-xr-work/out/kit
```

Confirm `"offline_9image_avb_verify": "PASS"` before touching your headset!

---

## Step 6 — Dry-Run & Flash Inactive Slot (`install`)

Run `install` natively on your USB host (not inside Docker) with the headset plugged directly into a reliable USB-C data port (avoid battery-cradle passthrough for long flashes!).

### 6A. Zero-Device-Contact Dry-Run Preview

```bash
python3 experiments/aosp-stage-c-init/aosp_xr_build.py install \
  --dry-run \
  --images-dir ~/aosp-xr-work/out/kit \
  --anchor-dtbo ~/aosp-xr-work/stock-738/dtbo.img \
  --anchor-recovery ~/aosp-xr-work/stock-738/recovery.img \
  --avb-pub-pem ~/aosp-xr-work/out/partitions/aosp_xr_avb.pub.pem
```

### 6B. Flash Your Inactive Slot & Boot Android XR 14

Put your headset into the **ABL bootloader** (`adb reboot bootloader`, or power on while holding Volume Down). Ensure battery is >= 40%.

- **First-time install from stock VIVE OS (replaces stock encrypted F2FS `userdata` with fresh ext4 `aosp_xr_data` + `aosp_xr_meta`):**
  ```bash
  python3 experiments/aosp-stage-c-init/aosp_xr_build.py install \
    --execute \
    --format-fresh-userdata \
    --mark-successful \
    --images-dir ~/aosp-xr-work/out/kit \
    --anchor-dtbo ~/aosp-xr-work/stock-738/dtbo.img \
    --anchor-recovery ~/aosp-xr-work/stock-738/recovery.img \
    --avb-pub-pem ~/aosp-xr-work/out/partitions/aosp_xr_avb.pub.pem
  ```
- **Subsequent AOSP-XR upgrades (preserves your existing AOSP-XR apps & data):**
  Omit `--format-fresh-userdata`!

What happens next:
1. The installer switches cleanly into `fastbootd`, shrinks/resizes dynamic partitions on your **inactive** slot within the 6.44 GB slot budget, and flashes `system`, `product`, `vendor`, `odm`, `dsp`, `modem`, `vbmeta_system`, `vbmeta`, and `boot`.
2. It switches the active slot to the newly flashed slot, formats `metadata`/`userdata` (if `--format-fresh-userdata` was passed), and boots.
3. On first boot (~40 seconds), `vive_optics_init --postboot` automatically seeds hand tracking (`input_pointer=2`) and first-boot provisioning so hands and boundary work immediately out of the box.
4. Once `sys.boot_completed=1` is reached, `install` verifies `SELinux=Enforcing`, `ro.boot.slot_suffix`, and `vive_optics_init --check-boot-health` (`avb_ok`), and permanently marks the slot successful!

---

## Switching Back to Stock VIVE OS (Dual-Slot Rollback)

Because your stock `.738` slot was never overwritten, switching back takes one command from bootloader:

```bash
adb reboot bootloader
# Replace 'a' or 'b' with whichever slot held your stock .738 VIVE OS:
fastboot set_active <stock_slot>
fastboot reboot
```

*(Note: `userdata` is shared across A/B slots on Android. After formatting `userdata` for AOSP-XR with `--format-fresh-userdata`, booting back into stock VIVE OS will start from a fresh `/data` setup unless you restored a separate backup.)*

---

## Troubleshooting

- **`fastboot` too old error:** Install current Google Android SDK Platform-Tools (`fastboot --version` must be `>= 33.0.0`). Older Linux distro packages (`28.x`/`29.x`) fail during `fastbootd` dynamic partition resizes.
- **`Source SHA-256 mismatch` in `prepare-config`:** Double-check that `--htc-965-dir` holds `.965` `vendor`/`odm` reconstructed from official `.738` -> `.965` OTA (not `.738` vendor/odm directly) and that `--sdk-zip` is the exact `xr-preview-arm64-v8a-playstore-34_r04.zip` build.
- **Headset reboots after ~60 seconds on first boot:** Make sure `--format-fresh-userdata` was passed on a first install from stock encrypted F2FS `userdata`, and verify you did not override `--init-stock` with the emulator ramdisk `init` (leaving `--init-stock` omitted auto-extracts the stock `.738` `first_stage_init` from `--boot-738`).
- **Stuck `adb` server on Linux after large APK sideloads:** Restart ADB with `ADB_LIBUSB=0 adb kill-server && ADB_LIBUSB=0 adb start-server`, and for 300+ MB APKs prefer `adb push app.apk /data/local/tmp/ && adb shell pm install -r /data/local/tmp/app.apk`.
- **Questions or hardware reports:** Open a thread in [GitHub Discussions](https://github.com/caratomic/AOSP-XR/discussions) or file an issue using the Hardware Verification template!
