"""Pinned read-only-data patch for HTC's twelve CPU fan-controller inputs."""
import hashlib
import struct

STOCK_SHA256 = '1e75c3a6bf01ca9a62d4f769a5e6a5a31f06a0086dd9b6411724ce941d0d1bbf'
TABLE_VA = 0xB1C0
OLD_ZONES = (1, 2, 3, 4, 7, 11, 8, 12, 9, 13, 10, 14)
CPU_TYPES = ('cpu-0-0-usr', 'cpu-0-1-usr', 'cpu-0-2-usr', 'cpu-0-3-usr',
             'cpu-1-0-usr', 'cpu-1-4-usr', 'cpu-1-1-usr', 'cpu-1-5-usr',
             'cpu-1-2-usr', 'cpu-1-6-usr', 'cpu-1-3-usr', 'cpu-1-7-usr')


def table_offset(raw):
    if raw[:6] != b'\x7fELF\x02\x01':
        raise ValueError('expected little-endian ELF64')
    phoff, = struct.unpack_from('<Q', raw, 32)
    stride, count = struct.unpack_from('<HH', raw, 54)
    for i in range(count):
        kind, flags, offset, va, _, file_size, _, _ = struct.unpack_from('<IIQQQQQQ', raw, phoff + i * stride)
        if kind == 1 and va <= TABLE_VA and TABLE_VA + 25 * 276 <= va + file_size:
            if flags & 2:
                raise ValueError('table unexpectedly writable')
            return offset + TABLE_VA - va
    raise ValueError('complete thermal table not found')


def patch(raw):
    if hashlib.sha256(raw).hexdigest() != STOCK_SHA256:
        raise ValueError('stock thermal-engine SHA-256 mismatch')
    offset = table_offset(raw)
    result = bytearray(raw)
    allowed = set()
    mapping = []
    for i, (old_zone, cpu_type) in enumerate(zip(OLD_ZONES, CPU_TYPES)):
        pos = offset + i * 276 + 4
        old = f'/sys/class/thermal/thermal_zone{old_zone}/temp'.encode()
        if raw[pos:pos + 128] != old + bytes(128 - len(old)):
            raise ValueError('unexpected table path or padding')
        new = ('/dev/vive_thermal/' + cpu_type).encode()
        result[pos:pos + 128] = new + bytes(128 - len(new))
        allowed.update(range(pos, pos + 128))
        mapping.append({'slot': i, 'old_zone': old_zone, 'type': cpu_type})
    changes = [i for i, (a, b) in enumerate(zip(raw, result)) if a != b]
    if not set(changes).issubset(allowed):
        raise ValueError('code, threshold, or unrelated data changed')
    return bytes(result), {'source_sha256': STOCK_SHA256,
                           'patched_sha256': hashlib.sha256(result).hexdigest(),
                           'changed_bytes': len(changes), 'cpu_inputs': mapping,
                           'scope': 'twelve CPU input path strings only; code and thresholds unchanged',
                           'hardware_admission': False}
