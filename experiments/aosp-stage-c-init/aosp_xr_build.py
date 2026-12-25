#!/usr/bin/env python3
"""Unified CLI entrypoint for AOSP-XR Stage-C bring-your-own-inputs workflows.

Dispatches cleanly to the three standalone offline pipeline stages plus the native host installer:
  - `ota`        -> extract_vive_965.py (authenticate & reconstruct allowlisted .965 OS images)
  - `partitions` -> bake_aosp_xr_partitions.py (bake system/product/vendor/odm/vbmeta_system + VNDK-30)
  - `boot`       -> build_clean_boot.py (assemble deterministic slot-agnostic Stage-C boot.img)
  - `install`    -> aosp_xr_install.py (native host USB slot-agnostic installer; refused in Docker)
"""
from __future__ import annotations

import importlib
import sys
from pathlib import Path
from typing import Optional, Sequence

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

SUBCOMMANDS = {
    "ota": ("extract_vive_965", "Authenticate & reconstruct allowlisted HTC .965 OS partitions", ()),
    "partitions": ("bake_aosp_xr_partitions", "Bake & verify system/product/vendor/odm/vbmeta_system + VNDK-30 APEX", ()),
    "prepare-config": ("prepare_aosp_config", "Assemble verified config tree locally from indie kit + .965 + 34_r04", ()),
    "boot": ("build_clean_boot", "Assemble deterministic slot-agnostic Stage-C boot.img from scratch", ()),
    "sign-kit": ("build_clean_boot", "Sign boot.img with delivery/startup AVB props, build vbmeta.img, verify 9-image AVB", ("sign-kit",)),
    "install": ("aosp_xr_install", "Host-native slot-agnostic USB installer (targets inactive slot)", ()),
}


def _print_help() -> None:
    print("usage: aosp_xr_build.py <ota|partitions|prepare-config|boot|sign-kit|install> [args...]\n")
    print("Subcommands:")
    for name, (_, desc, _) in SUBCOMMANDS.items():
        print(f"  {name:<12} {desc}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        _print_help()
        return 0
    cmd, rest = args[0], args[1:]
    if cmd not in SUBCOMMANDS:
        print(f"Unknown subcommand: {cmd!r}", file=sys.stderr)
        _print_help()
        return 2
    if cmd == "install" and Path("/.dockerenv").exists():
        print("Error: `install` must run natively on the USB host, not inside Docker.", file=sys.stderr)
        return 2
    mod_name, _, prefix = SUBCOMMANDS[cmd]
    mod = importlib.import_module(mod_name)
    return int(mod.main([*prefix, *rest]))


if __name__ == "__main__":
    raise SystemExit(main())
