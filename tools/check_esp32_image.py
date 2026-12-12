"""Check Arduino ESP32 binaries against the selected board's flash layout."""

import argparse
import hashlib
import os
import struct
from pathlib import Path


# Arduino-ESP32 3.3.10 and 3.3.13 ship the same 8 KiB OTA selector image.
BOOT_APP0_SHA256 = 'f94c5d786a7a8fab06ac5d10e33bf37711a6697636dc037559ea19cc410a17f0'

# Name, type, subtype, offset, length, flags in the ESP-IDF partition table.
SYSTEM_PARTITIONS = (
    ('nvs', 1, 2, 0x9000, 0x5000, 0),
    ('otadata', 1, 0, 0xe000, 0x2000, 0),
)
MIN_SPIFFS = SYSTEM_PARTITIONS + (
    ('app0', 0, 0x10, 0x10000, 0x1e0000, 0),
    ('app1', 0, 0x11, 0x1f0000, 0x1e0000, 0),
    ('spiffs', 1, 0x82, 0x3d0000, 0x20000, 0),
    ('coredump', 1, 3, 0x3f0000, 0x10000, 0),
)
AMOLED_16M = SYSTEM_PARTITIONS + (
    ('app0', 0, 0x10, 0x10000, 0x300000, 0),
    ('app1', 0, 0x11, 0x310000, 0x300000, 0),
    ('ffat', 1, 0x81, 0x610000, 0x9e0000, 0),
    ('coredump', 1, 3, 0xff0000, 0x10000, 0),
)
PROFILES = {
    's3-display': (16, AMOLED_16M),
    's3-headless': (4, MIN_SPIFFS),
    'p4-headless': (4, MIN_SPIFFS),
}


def check_partitions(table, expected, app_size):
    if len(table) != 0xc00:
        raise ValueError('Invalid ESP-IDF partition table length')
    slots = []
    for index, partition in enumerate(expected):
        magic, kind, subtype, start, size, name, flags = struct.unpack_from('<HBBII16sI', table, 32 * index)
        actual = (name.rstrip(b'\0').decode('ascii'), kind, subtype, start, size, flags)
        if magic != 0x50aa or actual != partition:
            raise ValueError(f'Partition {index}: expected {partition}, found {actual}')
        if kind == 0 and subtype in (0x10, 0x11):
            if app_size > size:
                raise ValueError(f'App ({app_size} bytes) exceeds {actual[0]} by {app_size - size} bytes')
            slots.append(size)
    end = len(expected) * 32
    checksum = b'\xeb\xeb' + b'\xff' * 14 + hashlib.md5(table[:end]).digest()
    if table[end:end + 32] != checksum or table[end + 32:].strip(b'\xff'):
        raise ValueError('Partition table checksum or terminator mismatch')
    if len(slots) != 2 or slots[0] != slots[1]:
        raise ValueError('Expected two equal OTA slots')
    return slots[0]


def verify_image(build, profile, flash_mib, expected, *, merged_mib=None):
    chip_id, boot_offset = {'s3': (9, 0), 'p4': (18, 0x2000)}[profile.split('-')[0]]
    prefix = build / 'HexWallet.ino'
    image = Path(f'{prefix}.merged.bin').read_bytes()
    app = Path(f'{prefix}.bin').read_bytes()
    table = Path(f'{prefix}.partitions.bin').read_bytes()
    bootloader = Path(f'{prefix}.bootloader.bin').read_bytes()
    if len(image) != (merged_mib or flash_mib) * 1024**2:
        raise ValueError('Unexpected merged image size')
    slot = check_partitions(table, expected, len(app))
    for name, component in [('bootloader', bootloader), ('app', app)]:
        if (len(component) < 56 or component[0] != 0xe9 or
                struct.unpack_from('<H', component, 12)[0] != chip_id or
                1 << (component[3] >> 4) != flash_mib):
            raise ValueError(f'{name} header does not match {profile} with {flash_mib} MiB flash')
        if component[23] != 1 or hashlib.sha256(component[:-32]).digest() != component[-32:]:
            raise ValueError(f'{name} SHA-256 mismatch')
    elf_hash = hashlib.sha256(Path(f'{prefix}.elf').read_bytes()).digest()
    if app[0xb0:0xd0] != elf_hash:
        raise ValueError('Embedded ELF digest mismatch')

    ota_data = (build / 'boot_app0.bin').read_bytes()
    if hashlib.sha256(ota_data).hexdigest() != BOOT_APP0_SHA256:
        raise ValueError('Unexpected OTA initialization data in boot_app0.bin')
    factory = bytearray(b'\xff') * len(image)
    for offset, limit, blob in [(boot_offset, 0x8000, bootloader), (0x8000, 0x9000, table),
                                (0xe000, 0x10000, ota_data), (0x10000, 0x10000 + slot, app)]:
        if not blob or offset + len(blob) > limit:
            raise ValueError(f'Component outside programming range at {offset:#x}')
        factory[offset:offset + len(blob)] = blob
    if factory != image:
        raise ValueError('Factory image contains unexpected contents or offsets')

    factory_hash = hashlib.sha256(image).hexdigest()
    app_hash = hashlib.sha256(app).hexdigest()
    free = slot - len(app)
    print(f'factory={len(image)} bytes sha256={factory_hash}')
    print(f'app={len(app)} bytes sha256={app_hash} elf_sha256={elf_hash.hex()}')
    print(f'profile={profile} flash={flash_mib} MiB ota_slots={slot} bytes each free={free} bytes per slot')
    if summary := os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(summary, 'a', encoding='utf-8') as report:
            report.write(f'### {profile} · {flash_mib} MiB flash\n\n'
                         '| App bytes | Bytes per OTA slot | Free per slot | Used |\n'
                         '| ---: | ---: | ---: | ---: |\n'
                         f'| {len(app):,} | {slot:,} | {free:,} | {len(app) / slot:.1%} |\n\n'
                         f'App SHA-256 `{app_hash}`  \nMerged SHA-256 `{factory_hash}`  \n'
                         f'ELF SHA-256 `{elf_hash.hex()}`\n\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('profile', choices=PROFILES)
    args = parser.parse_args()
    verify_image(args.build, args.profile, *PROFILES[args.profile])
