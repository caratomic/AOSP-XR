## Summary

- What does this PR change, and which layer does it affect (`aosp` reusable OS spine vs. headset-specific hardware layer)?

## Verification

- [ ] Offline unit tests pass (`python3 -m unittest discover -s experiments/aosp-stage-c-init -p 'test_*.py'`)
- [ ] Zero proprietary firmware, APKs, private keys, host `adbkey*`, or personal calibration dumps included
- [ ] Bootchain / TrustZone / persistent partitions remain strictly untouched

### Hardware Testing (if applicable)

- Observed on physical headset? (Yes / No — offline only)
- Slot suffix, SELinux mode (`Enforcing`), refresh rate, and notes:
