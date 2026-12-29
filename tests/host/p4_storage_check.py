"""Exercise the Board 7 partition geometry and LittleFS commit sequence on simulated flash."""

import hashlib
import struct
import sys
import tempfile
from pathlib import Path

from littlefs import LittleFS, UserContext

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools'))
from check_p4_image import verify


def check_rejected_images(build, flash_mib):
    # Mutate copies only. Each rejection must come from the relevant guard,
    # before the generic component digest check or any attempt to program.
    with tempfile.TemporaryDirectory(dir=build) as directory:
        scratch = Path(directory)
        plan = (build / 'flash_args').read_text()
        boot = (build / 'HexWallet.ino.bootloader.bin').read_bytes()
        app = (build / 'HexWallet.ino.bin').read_bytes()
        (scratch / 'HexWallet.ino.bin').write_bytes(app)

        def rejected(reason, flags=plan, loader=boot, size=flash_mib):
            (scratch / 'flash_args').write_text(flags)
            (scratch / 'HexWallet.ino.bootloader.bin').write_bytes(loader)
            try:
                verify(scratch, size)
            except ValueError as error:
                if reason not in str(error):
                    raise
            else:
                raise AssertionError('Accepted invalid Board 7 programming plan')

        rejected('NOR size', size=32 if flash_mib == 8 else 8)
        rejected('programming mode', flags=plan.replace('dio', 'qio'))
        rejected('component programming', flags=plan + '\n0x9000 nvs.bin\n')
        rejected('component programming', flags=plan.replace('0x10000', '0x9000'))
        for offset in (2, 3, 15, 17):
            damaged = bytearray(boot)
            damaged[offset] ^= 1
            rejected('requires DIO', loader=damaged)
        (scratch / 'HexWallet.ino.bin').write_bytes(app[:20])
        rejected('HexWallet.ino.bin requires DIO')


class Flash(UserContext):
    def __init__(self, memory):
        super().__init__(buffer=memory)
        self.journal = None

    def read(self, cfg, block, off, size):
        start = block * cfg.block_size + off
        return bytearray(self.buffer[start:start + size])

    def prog(self, cfg, block, off, data):
        start = block * cfg.block_size + off
        if self.journal is not None:
            self.journal.append((start, bytes(data)))
        assert all((a & b) == b for a, b in zip(self.buffer[start:start + len(data)], data))
        self.buffer[start:start + len(data)] = data
        return 0

    def erase(self, cfg, block):
        start = block * cfg.block_size
        erased = b'\xff' * cfg.block_size
        if self.journal is not None:
            self.journal.append((start, erased))
        self.buffer[start:start + cfg.block_size] = erased
        return 0


def volume(context):
    return LittleFS(context=context, mount=False, block_count=len(context.buffer) // 4096, block_size=4096, block_cycles=512,
                    read_size=128, prog_size=128, lookahead_size=128, cache_size=512, name_max=63)


def table(count):
    records = bytearray(b'HXCT' + bytes([2, count]))
    for i in range(count):
        records.extend(struct.pack('<16sB32sB32sB13s12s24sB', b'eth', 0, bytes([i + 1]) * 20, 20,
                                   b'', 0, b'', f'T{i}'.encode(), f'Token {i}'.encode(), 18))
    return records + hashlib.sha256(records).digest()[:8]


def read_table(context):
    fs = volume(context)
    fs.mount()
    with fs.open('tokens', 'rb') as file:
        result = file.read()
    fs.unmount()
    return result


def check_upgrade_ranges(build, memory, assets):
    table_bytes = (build / 'HexWallet.ino.partitions.bin').read_bytes()
    parts = {}
    for magic, _, _, offset, size, label, _ in struct.iter_unpack('<HBBII16sI', table_bytes):
        if magic != 0x50aa:
            break
        parts[label.rstrip(b'\0').decode()] = (offset, size)

    def program(start, data, limit):
        end = start + (len(data) + 4095) // 4096 * 4096
        assert start % 4096 == 0 and start < end <= limit <= len(memory)
        memory[start:end] = b'\xff' * (end - start)
        memory[start:start + len(data)] = data

    # These are the locations of user records in the old layout.
    saved = {}
    for i, (start, length) in enumerate([(0x9000, 0x5000), (0x3d0000, 0x20000), (0x400000, 0x1000)]):
        saved[start] = bytes([0xa0 + i]) * length
        memory[start:start + length] = saved[start]

    assets_digest = hashlib.sha256(assets).digest()
    flags, *images = (build / 'flash_args').read_text().splitlines()
    assert f'--flash-size {len(memory) // 1024**2}MB' in flags
    written = []
    for line in images:
        addr, name = line.split()
        start = int(addr, 0)
        program(start, (build / name).read_bytes(), len(memory))
        written.append(start)
    assert written == [0x2000, 0x8000, 0xe000, 0x10000]
    assert all(memory[start:start + len(data)] == data for start, data in saved.items())
    assert hashlib.sha256(assets).digest() == assets_digest

    app = (build / 'HexWallet.ino.bin').read_bytes()
    for slot in ('app1', 'app0'):
        start, size = parts[slot]
        end = start + size
        before = hashlib.sha256(memory[:start]).digest(), hashlib.sha256(memory[end:]).digest()
        memory[start:end] = b'\xff' * size
        program(start, app, end)
        assert memory[start:start + len(app)] == app
        assert (hashlib.sha256(memory[:start]).digest(), hashlib.sha256(memory[end:]).digest()) == before
    assert hashlib.sha256(assets).digest() == assets_digest


def check(build):
    factory = (build / 'HexWallet.ino.merged.bin').read_bytes()
    assert len(factory) == 8 * 1024**2
    flash_mib = 1 << ((build / 'HexWallet.ino.bootloader.bin').read_bytes()[3] >> 4)
    check_rejected_images(build, flash_mib)
    offset, length, chunks = {8: (0x7d0000, 0x20000, 1), 32: (0x800000, 0x1800000, 272)}[flash_mib]
    memory = bytearray(b'\xff') * (flash_mib * 1024**2)
    memory[:len(factory)] = factory
    assets = memoryview(memory)[offset:offset + length]
    chip = Flash(assets)
    fs = volume(chip)
    fs.format()
    fs.mount()
    old, new = table(3), table(64)
    with fs.open('tokens', 'wb') as file:
        file.write(old)
    # On the 32 MiB board, span both sides of the 24-bit address boundary.
    chunk = bytes(range(256)) * 256
    with fs.open('catalog-data', 'wb') as file:
        for i in range(chunks):
            file.write(struct.pack('<I', i) + chunk[4:])
    fs.unmount()
    assert read_table(chip) == old
    fs.mount()
    initial = bytearray(assets)
    chip.journal = []
    with fs.open('tokens.tmp', 'wb') as file:
        file.write(new)
        file.flush()
    fs.rename('tokens.tmp', 'tokens')
    fs.unmount()
    assert read_table(chip) == new

    # Replay loss of power halfway through and immediately after every erase/program.
    replay = Flash(initial)
    for start, data in chip.journal:
        mid = len(data) // 2
        initial[start:start + mid] = data[:mid]
        assert read_table(replay) in (old, new)
        initial[start + mid:start + len(data)] = data[mid:]
        assert read_table(replay) in (old, new)
    assert read_table(replay) == new
    assert memory[:offset] == factory[:offset] and memory[offset + length:] == factory[offset + length:]
    check_upgrade_ranges(build, memory, assets)
    # A merged image covers the small board's assets. Only component writes
    # preserve them during migration. Verify the data before simulating erasure.
    before = hashlib.sha256(assets).digest()
    assert read_table(chip) == new
    fs.mount()
    with fs.open('catalog-data', 'rb') as file:
        for i in range(chunks):
            assert file.read(len(chunk)) == struct.pack('<I', i) + chunk[4:]
        assert not file.read(1)
    fs.unmount()
    memory[:len(factory)] = factory
    if flash_mib == 8:
        assert assets == b'\xff' * length
    else:
        assert hashlib.sha256(assets).digest() == before and read_table(chip) == new
    print(f'{flash_mib} MiB NOR simulation passed: {chunks * len(chunk)} bytes read, {2 * len(chip.journal)} interrupted writes, '
          'migration with retained NVS/SPIFFS/keys, both OTA slot ranges and factory programming')


if __name__ == '__main__':
    check(Path(sys.argv[1]))
