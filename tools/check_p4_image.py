"""Verify the Board 7 factory image with the selected external NOR capacity."""

import argparse
import struct
from pathlib import Path

if __package__:
    from .check_esp32_image import SYSTEM_PARTITIONS, verify_image
else:
    from check_esp32_image import SYSTEM_PARTITIONS, verify_image


def verify(build, flash_mib):
    assets_offset, assets_size = {8: (0x7d0000, 0x20000), 32: (0x800000, 0x1800000)}[flash_mib]
    expected = SYSTEM_PARTITIONS + (
        ('app0', 0, 0x10, 0x10000, 0x3c0000, 0), ('spiffs', 1, 0x82, 0x3d0000, 0x20000, 0),
        ('nvs_keys', 1, 4, 0x400000, 0x1000, 1), ('app1', 0, 0x11, 0x410000, 0x3c0000, 0),
        ('assets', 1, 0x83, assets_offset, assets_size, 0),
    )
    # Check the actual programming plan separately from the merged factory
    # image. Extra writes or a stale app offset could erase retained data.
    flags, *writes = [line.split() for line in (build / 'flash_args').read_text().splitlines() if line.strip()]
    if flags != ['--flash-mode', 'dio', '--flash-freq', '80m', '--flash-size', f'{flash_mib}MB']:
        raise ValueError('Unexpected programming mode, clock or NOR size')
    if writes != [['0x2000', 'HexWallet.ino.bootloader.bin'], ['0x8000', 'HexWallet.ino.partitions.bin'],
                  ['0xe000', 'boot_app0.bin'], ['0x10000', 'HexWallet.ino.bin']]:
        raise ValueError('Unexpected component programming addresses or files')
    for name in ('HexWallet.ino.bootloader.bin', 'HexWallet.ino.bin'):
        with (build / name).open('rb') as image:
            header = image.read(24)
        if (len(header) != 24 or header[2] != 2 or header[3] & 15 != 15 or
                struct.unpack_from('<HH', header, 15) != (301, 399)):
            raise ValueError(f'{name} requires DIO 80 MHz and P4 revisions 3.1 through 3.99')
    # The 32 MiB build stops before the external assets volume.
    verify_image(build, 'p4-display', flash_mib, expected, merged_mib=8)
    print(f'assets={assets_offset:#x}..{assets_offset + assets_size - 1:#x} ({assets_size} bytes)')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('flash_mib', type=int, choices=(8, 32))
    args = parser.parse_args()
    verify(args.build, args.flash_mib)
