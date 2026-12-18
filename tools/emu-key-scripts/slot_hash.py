#!/usr/bin/env python3
"""
slot_hash.py - reimplementation of the payload EAT-name hash at 0x407f70.

Descriptor (16 bytes) = d0 target, d1 init, d2 multiplier, d3 rotate.
Call-site seed = xor constant, count = variant 0..5.

Zero execution: pure arithmetic over static bytes.
"""
import struct
import sys

M = 0xFFFFFFFF


def rol32(v, n):
    n &= 0x1F
    return ((v << n) | (v >> (32 - n))) & M if n else v & M


def slot_hash(name, d1, d2, rot, seed, variant, maxlen=0x100):
    b = name.encode('latin1') if isinstance(name, str) else name
    b = b[:maxlen].split(b'\x00')[0]
    h = d1 & M
    mult = d2 & M
    rot &= 0x1F
    seed &= M
    for x in b:
        c = (x + 0x20) & 0xFF if 0x41 <= x <= 0x5A else x
        if variant == 0:
            h = (h * mult) & M
            h ^= c
            h = rol32(h, rot)
            h ^= seed
        elif variant == 1:
            h = (h * mult) & M
            h ^= c
            h ^= seed
            h = rol32(h, rot)
        elif variant == 2:
            h = rol32(h, rot)
            h = (h * mult) & M
            h ^= c
            h ^= seed
        elif variant == 3:
            h = rol32(h, rot)
            h ^= seed
            h = (h * mult) & M
            h ^= c
        elif variant == 4:
            h ^= seed
            h = (h * mult) & M
            h ^= c
            h = rol32(h, rot)
        elif variant == 5:
            h ^= seed
            h = rol32(h, rot)
            h = (h * mult) & M
            h ^= c
        else:
            raise ValueError(f'bad variant {variant}')
    return h


# descriptors dumped from the payload image (static .rdata)
DESC = {
    0x471ac0: (0x64556e47, 0x2090c541, 0xa1d99661, 0x0b),
    0x471ad0: (0xadf10eba, 0xa41641e5, 0xe1cf7705, 0x0a),
    0x471ae0: (0xe1165d48, 0x32f15d65, 0x945edbf3, 0x1b),
    0x471af0: (0xd227cbb0, 0x63368867, 0xd0537111, 0x0a),
    0x471b00: (0xd67b049c, 0x4af8dd49, 0xb1be5adf, 0x06),
    0x471b10: (0x41387ee9, 0x81423afd, 0x98a6962f, 0x18),
    0x471b20: (0x31946bbd, 0x83f71405, 0x8fa56db3, 0x06),
    0x471b30: (0xa53f6d2b, 0x7f8fcb3d, 0xfd3900c1, 0x19),
    0x471b40: (0xa86f8cb7, 0xfc49b4b1, 0xc4365d53, 0x08),
    0x471b50: (0xcaea59bb, 0xfb6bd92f, 0xd7544245, 0x11),
    0x471b60: (0x53a152ac, 0x212bb311, 0xfa5f4913, 0x19),
    0x471b70: (0xff4c1ad5, 0xafe7b2db, 0xef3237bf, 0x08),
}

# (struct_va, seed, count) per screenshot call site order 0x41403e..0x4141bb
SCREEN_CALLS = [
    (0x471ad0, 0xb5954f8e, 4),
    (0x471ae0, 0x576ff8b5, 4),
    (0x471af0, 0xc0fc4a15, 2),
    (0x471b00, 0xe45c4da9, 1),
    (0x471b10, 0x4c61240d, 5),
    (0x471b20, 0x2ac4daab, 3),
    (0x471b30, 0x5f67e56c, 5),
    (0x471b40, 0x7ba1c5bf, 0),
    (0x471b50, 0xba2d378b, 2),
]

if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == 'validate':
        # native_slots.json records (struct_va, seed, count, dword0, api)
        import json, os, struct
        here = os.path.dirname(os.path.abspath(__file__))
        import amatera_deepdive as ad
        img = ad.load_image()
        d = json.load(open(os.path.join(here, 'native_slots.json')))
        for s in d['slots']:
            va = int(s['struct_va'], 16)
            raw = ad.get(img, va, 16)
            if not raw:
                print(f"{s['api']:<26} struct {s['struct_va']} unmapped")
                continue
            d0, d1, d2, rot = struct.unpack('<4I', raw)
            got = slot_hash(s['api'], d1, d2, rot, int(s['seed'], 16), s['count'])
            ok = got == int(s['dword0'], 16) and d0 == int(s['dword0'], 16)
            print(f"{s['api']:<26} calc={got:#010x} want={s['dword0']} {'MATCH' if ok else 'MISS'}")
        print("extra known structs:")
        for va, name in [(0x46f060, 'LdrLoadDll'), (0x470720, 'DeleteSecurityContext'),
                         (0x470730, 'FreeContextBuffer'), (0x4719c0, 'GetCurrentThreadId'),
                         (0x487610, 'ReleaseSemaphore'), (0x487620, 'RtlCreateUserThread'),
                         (0x4711c0, 'LocalFree')]:
            raw = ad.get(img, va, 16)
            d0, d1, d2, rot = struct.unpack('<4I', raw)
            print(f"{name:<26} {va:#x} d0={d0:#010x} d1={d1:#010x} d2={d2:#010x} rot={rot}")

    else:
        # resolve screen descriptors against all exports of provided DLLs
        import pefile
        targets = {}
        for va, seed, cnt in SCREEN_CALLS:
            d0 = DESC[va][0]
            targets.setdefault((d0, seed, cnt, va), [])
        for dll in sys.argv[1:]:
            pe = pefile.PE(dll, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
            for exp in getattr(pe, 'DIRECTORY_ENTRY_EXPORT', []).symbols:
                nm = exp.name.decode('latin1') if exp.name else f'ord{exp.ordinal}'
                for (d0, seed, cnt, va), lst in targets.items():
                    _, d1, d2, rot = DESC[va]
                    if slot_hash(nm, d1, d2, rot, seed, cnt) == d0:
                        lst.append(nm)
            pe.close()
        for va, seed, cnt in SCREEN_CALLS:
            d0 = DESC[va][0]
            print(f"{va:#x} target={d0:#010x} seed={seed:#010x} variant={cnt} -> {targets[(d0,seed,cnt,va)]}")
