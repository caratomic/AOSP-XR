# VIVE XR Elite Shipping-Parity Boundary UI (`experiments/vive-boundary-ui`)

Restores stock shipping Android XR VST Boundary controls on VIVE XR Elite (`34_r04`) to match shipping Samsung Galaxy XR (`SM-I610`) hardware parity without modifying `XrSystemUI.apk` or `Settings.apk`.

## Components

1. **`qs-overlay/` (`ViveXrQuickSettingsOverlay.apk`)**
   - Static, priority-10 RRO (`package="com.vive.xr.systemui.rro.qs"`, `targetPackage="com.android.systemui"`) staged alongside `XrSystemUiQuickSettingsOverlay.apk` (`priority=1`) in `/system_ext/overlay`.
   - Preserves all XR Material highlight colors, dimensions, drawables, and `TextAppearance.QS*` styles from `XrSystemUiQuickSettingsOverlay.apk` while overriding only `quick_settings_tiles_default` and `quick_settings_tiles_stock`.

2. **`boundary-settings/` (`ViveXrBoundarySettings.apk` + `privapp-permissions-vive-boundary.xml`)**
   - Privileged system companion app staged into `/system_ext/priv-app/ViveXrBoundarySettings/` with its allowlist in `/system_ext/etc/permissions/privapp-permissions-vive-boundary.xml`.
   - Handles `android.settings.GUARDIAN_SETTINGS` (fired when long-pressing the Quick Settings **Boundary** tile).
   - Injects a native **Boundary** entry into Android XR Settings (`com.android.settings.action.IA_SETTINGS`, category `com.android.settings.category.ia.homepage`, order `-75` right below Display).
   - Mirrors Galaxy XR `SM-I610` `res/xml/xr_guardian_settings.xml` controls and broadcasts (`ix.moohan.sysui.TOGGLE_GUARDIAN_SETUP` with string `action` extras `"1"`, `"2"`, `"3"`, plus `Settings.System.guardian_radius` and first-time OOBE reset).

## Quick Settings Tile Change Inventory (Emulator Overlay vs Shipping VIVE VST Overlay)

| Tile Spec | Previous (`34_r04` Emulator Overlay / Live User Tray) | New Shipping VIVE VST Overlay | Status / Rationale |
| :--- | :--- | :--- | :--- |
| `impress_editor` | Present in `default` and `stock` | **Removed** from `default` and `stock` | Emulator/dev 3D Impress scene-graph inspector; absent on shipping Galaxy XR (`SM-I610`). |
| `dbg:mem` | Present in persisted user `sysui_qs_tiles` | **Removed** on one-time migration | AOSP developer debug memory tile; absent on shipping hardware. |
| `showactualhands` | Present in persisted user `sysui_qs_tiles` and `stock` | **Demoted** to `stock` (Edit catalog only) | Developer hand-skeleton overlay; hidden from default tray, still re-addable via QS Edit. |
| `boundary_placement` | Stripped by emulator overlay | **Restored** in `default` and `stock` | Core shipping VST Boundary placement tile (`tap` = move boundary, `long-press` = Boundary Settings). |
| `passthrough` | Stripped by emulator overlay | **Restored** in `default` and `stock` | Core shipping VST Passthrough toggle (matches `SM-I610`). |
| `ptwindow` | Stripped by emulator overlay | **Restored** in `default` and `stock` | Shipping VST Passthrough Window tile (present in base `34_r04 XrSystemUI.apk`). |
| `floor` | Only in `stock` | **Promoted** to `default` and `stock` | Shipping Galaxy XR (`SM-I610`) includes Floor Level directly in `default`. |
| `bt` | Present in `default` and `stock` | **Retained** (`bt` over `xrbt`) | Proven working Bluetooth tile on VIVE `34_r04`. |
| `internet`, `recenter`, `travelmode`, `mictoggle`, `screenrecord`, `screenshot`, `auto_spatialization`, `dark`, `dnd`, `cast`, `SafetyCenterQsTileService` | Present in `default` | **Retained** in `default` and `stock` | Standard shipping Android XR quick settings tiles. |
| `airplane`, `location`, `inversion`, `color_correction`, `font_scaling` | Present in `stock` | **Retained** in `stock` | Standard edit-sheet catalog tiles. |

## Build

```bash
bash experiments/vive-boundary-ui/build.sh /tmp/vive-boundary-ui-out
```
