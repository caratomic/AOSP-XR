import hashlib
import struct
import unittest
from unittest.mock import patch as mock_patch
import thermal_zone_map as module


class ThermalPatchTests(unittest.TestCase):
    def fixture(self):
        raw = bytearray(0xE000)
        raw[:6] = b'\x7fELF\x02\x01'
        struct.pack_into('<Q', raw, 32, 64)
        struct.pack_into('<HH', raw, 54, 56, 1)
        struct.pack_into('<IIQQQQQQ', raw, 64, 1, 4, 0, 0, 0, len(raw), len(raw), 4096)
        for i, zone in enumerate(module.OLD_ZONES):
            path = f'/sys/class/thermal/thermal_zone{zone}/temp'.encode()
            at = module.TABLE_VA + i * 276 + 4
            raw[at:at + len(path)] = path
        return bytes(raw)

    def test_only_cpu_paths_change(self):
        raw = self.fixture()
        with mock_patch.object(module, 'STOCK_SHA256', hashlib.sha256(raw).hexdigest()):
            result, info = module.patch(raw)
        self.assertEqual(len(raw), len(result))
        self.assertFalse(info['hardware_admission'])
        self.assertEqual(raw[module.TABLE_VA + 12 * 276:], result[module.TABLE_VA + 12 * 276:])
        self.assertEqual(result.count(b'/dev/vive_thermal/'), 12)

    def test_wrong_binary_rejected(self):
        with self.assertRaises(ValueError):
            module.patch(self.fixture())

    def test_unexpected_table_rejected(self):
        raw = bytearray(self.fixture())
        raw[module.TABLE_VA + 5] ^= 1
        with mock_patch.object(module, 'STOCK_SHA256', hashlib.sha256(raw).hexdigest()):
            with self.assertRaises(ValueError):
                module.patch(bytes(raw))


if __name__ == '__main__':
    unittest.main()
