"""Verify the Board 7 factory image with the selected external NOR capacity."""

import sys
from pathlib import Path

if __package__:
    from .check_esp32_image import SYSTEM_PARTITIONS, verify_image
else:
    from check_esp32_image import SYSTEM_PARTITIONS, verify_image


def verify(build, flash_mib=32):
    assets_offset, assets_size = {8: (0x7d0000, 0x20000), 32: (0x800000, 0x1800000)}[flash_mib]
    expected = SYSTEM_PARTITIONS + (
        ('app0', 0, 0x10, 0x10000, 0x3c0000, 0), ('spiffs', 1, 0x82, 0x3d0000, 0x20000, 0),
        ('nvs_keys', 1, 4, 0x400000, 0x1000, 1), ('app1', 0, 0x11, 0x410000, 0x3c0000, 0),
        ('assets', 1, 0x83, assets_offset, assets_size, 0),
    )
    # The 32 MiB build stops before the external assets volume.
    verify_image(build, 'p4-display', flash_mib, expected, merged_mib=8)
    print(f'assets={assets_offset:#x}..{assets_offset + assets_size - 1:#x} ({assets_size} bytes)')


if __name__ == '__main__':
    verify(Path(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else 32)
