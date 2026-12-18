#!/usr/bin/env python3
"""step3_hash_validate.py - byte-exact validation of the worker-hash transcription.

Reads /tmp/eb_cap.json produced by `EB_CAP=1 python3 analysis/emu/emu37.py`.
The capture contains, for round t=0 and t=1 of the first compression block:
the general registers, the stack slots used by the round, all 64 W words, and
the 64-byte input block.

Checks:
  1. W[0..63] equals the standard SHA-256 message schedule of the block.
  2. The literal instruction-level transcription of one round (see
     step3_hash_transcription.md) maps the captured t=0 state exactly onto the
     captured t=1 state, for every register and slot.

Exit code 0 only if both checks pass for every captured pair.
"""
import json
import struct
import sys

M32 = 0xFFFFFFFF


def rol(v, n):
    n &= 31
    return ((v << n) | (v >> (32 - n))) & M32 if n else v & M32


def bswap(v):
    return struct.unpack('<I', struct.pack('>I', v & M32))[0]


def standard_schedule(block):
    w = [bswap(struct.unpack_from('<I', block, 4 * i)[0]) for i in range(16)]
    for i in range(16, 64):
        s0 = (rol(w[i - 15], 25) ^ rol(w[i - 15], 14) ^ (w[i - 15] >> 3)) & M32
        s1 = (rol(w[i - 2], 15) ^ rol(w[i - 2], 13) ^ (w[i - 2] >> 10)) & M32
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & M32)
    return w


def one_round(st, kt):
    """Literal transcription of 0x1001fbc8..0x1001fc8e (see the md document)."""
    r = dict(st['regs'])
    s = dict(st['slots'])
    w = st['W']
    t = s[4]

    edi = s[0]                                   # 0x1001fbc8
    eax = s[0x20]                                # 0x1001fbcf
    if t >= 0x40:                                # 0x1001fbdb
        return None
    ebp = r['ebx']                               # 0x1001fbd4
    ebx = r['ecx']                               # 0x1001fbd6
    s[0] = eax                                   # 0x1001fbd8
    eax = s[4]                                   # 0x1001fbe9  eax = t

    ecx = rol(r['esi'], 26)                       # 0x1001fbed
    s[0x3c] = edi                                # 0x1001fbe3
    edi = rol(r['esi'], 21)                       # 0x1001fbf0
    edi ^= ecx                                   # 0x1001fbf3
    ecx = rol(r['esi'], 7)                        # 0x1001fbf7
    ecx ^= edi                                   # 0x1001fbfa

    edi = r['esi'] & ebx                         # 0x1001fbfe
    edx = (r['edx'] + edi) & M32                  # 0x1001fc00
    edi = (~r['esi']) & M32                       # 0x1001fc04
    edi &= ebp                                  # 0x1001fc06
    edx = (edx + edi) & M32                       # 0x1001fc08

    edi = eax                                   # 0x1001fc0a
    edi |= 1                                    # 0x1001fc0c
    edx = (edx + ecx) & M32                       # 0x1001fc0f
    ecx = eax                                   # 0x1001fc11
    edi = (edi * s[0x18]) & M32                   # 0x1001fc13
    cl = ecx & 0xf                              # 0x1001fc18
    edi = rol(edi, cl)                          # 0x1001fc1b
    edi ^= kt[t]                                # 0x1001fc1d
    edx = (edx + edi) & M32                       # 0x1001fc3d
    s[0x38] = r['esi']                            # 0x1001fc24
    esi = s[0x1c]                               # 0x1001fc28
    eax = s[0x3c]                               # 0x1001fc2c
    s[0x34] = ebp                               # 0x1001fc30
    ebp = s[0]                                  # 0x1001fc34
    s[0x20] = esi                               # 0x1001fc43
    s[0x40] = ebx                               # 0x1001fc37

    ecx = rol(esi, 30)                          # 0x1001fc47
    edi = rol(esi, 19)                          # 0x1001fc4a
    ebx = eax ^ ebp                             # 0x1001fc4d
    edi ^= ecx                                  # 0x1001fc4f
    ecx = rol(esi, 10)                          # 0x1001fc55
    ebx &= esi                                  # 0x1001fc53
    ecx ^= edi                                  # 0x1001fc58
    edi = eax                                   # 0x1001fc5a
    edi &= ebp                                  # 0x1001fc5c
    ebp = s[4]                                  # 0x1001fc5e
    edi ^= ebx                                  # 0x1001fc62
    ebx = s[8]                                  # 0x1001fc64
    s[8] = eax                                  # 0x1001fc68
    edi = (edi + ecx) & M32                      # 0x1001fc6c
    ecx = s[0x38]                               # 0x1001fc6e
    edx = (edx + w[ebp]) & M32                   # 0x1001fc72
    ebx = (ebx + edx) & M32                      # 0x1001fc79
    edi = (edi + edx) & M32                      # 0x1001fc7b
    s[4] = ebp + 1                              # 0x1001fc7d/80
    esi = ebx                                   # 0x1001fc84
    ebx = s[0x40]                               # 0x1001fc86
    edx = s[0x34]                               # 0x1001fc8a
    s[0x1c] = edi                               # 0x1001fc8e

    return {'regs': {'eax': eax, 'ebx': ebx, 'ecx': ecx, 'edx': edx,
                     'esi': esi, 'edi': edi, 'ebp': ebp},
            'slots': {k: s[k] for k in (0, 4, 8, 0x18, 0x1c, 0x20)}}


def main():
    caps = json.load(open('/tmp/eb_cap.json'))
    if len(caps) < 2:
        print(f'FAIL: need captures for t=0 and t=1, got {len(caps)}')
        return 1
    c0 = next(c for c in caps if c['t'] == 0)
    c1 = next(c for c in caps if c['t'] == 1)
    for c in (c0, c1):
        c['slots'] = {int(k): v for k, v in c['slots'].items()}

    block = bytes.fromhex(c0['block'])
    want_w = standard_schedule(block)
    w_ok = want_w == c0['W']
    print(f'[W] standard SHA-256 schedule of block {block[:8].hex()}...: '
          f'{"64/64 MATCH" if w_ok else "MISMATCH"}')
    if not w_ok:
        for i, (a, b) in enumerate(zip(want_w, c0['W'])):
            if a != b:
                print(f'  W[{i}] expected {a:08x} captured {b:08x}')
                break

    # KT constants read from the image at run time by the caller; here from table.
    kt = json.load(open('/tmp/eb_kt.json')) if __import__('os').path.exists('/tmp/eb_kt.json') else None
    if kt is None:
        print('FAIL: /tmp/eb_kt.json (64 dwords at 0x100ab8bc) missing')
        return 1
    got = one_round(c0, kt)
    if got is None:
        print('FAIL: t=0 capture has t>=0x40')
        return 1
    bad = []
    for k, v in got['regs'].items():
        if c1['regs'][k] != v:
            bad.append(f'reg {k}: predicted {v:#x} captured {c1["regs"][k]:#x}')
    for k, v in got['slots'].items():
        if c1['slots'][k] != v:
            bad.append(f'slot {k:#x}: predicted {v:#x} captured {c1["slots"][k]:#x}')
    print(f'[round] t=0 -> t=1: '
          f'{"13/13 fields MATCH" if not bad else str(len(bad)) + " MISMATCH"}')
    for b in bad:
        print('  ' + b)
    ok = w_ok and not bad
    print('[result] ' + ('VALIDATION PASS' if ok else 'VALIDATION FAIL'))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
