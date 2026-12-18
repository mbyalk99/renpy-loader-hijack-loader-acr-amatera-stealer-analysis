#!/usr/bin/env python3
"""export_hash.py - reimplementation of the payload EAT export-name hash at
0x40587f, plus a rainbow table over ntdll_exports_corpus.txt.

Hash (from 0x40587f-0x4058e0):
    if (!s || !maxlen) return 0
    len = strlen(s) capped at maxlen
    h = 0x24550257
    for b in s[:len]:
        c = lower(b) if 'A' <= b <= 'Z' else b
        h ^= 0xcaab8812
        h = rol32(h, 13, after) with:
        h = ((h * 0xdd78fd49) ^ c) rotated left 13
    return h
"""
import json
import sys

CORPUS = '/workspaces/exe-bytes/analysis/emu/ntdll_exports_corpus.txt'
M = 0xFFFFFFFF


def rol32(v, n):
    n &= 31
    return ((v << n) | (v >> (32 - n))) & M if n else v & M


def export_hash(s, maxlen=0x100):
    if not s or not maxlen:
        return 0
    b = s.encode('latin1') if isinstance(s, str) else s
    b = b[:maxlen].split(b'\x00')[0]
    h = 0x24550257
    for x in b:
        c = (x | 0x20) if 0x41 <= x <= 0x5A else x
        h ^= 0xcaab8812
        h = ((h * 0xdd78fd49) & M) ^ c
        h = rol32(h, 13)
    return h


def build_table():
    table = {}
    collisions = {}
    for line in open(CORPUS):
        nm = line.strip()
        if not nm:
            continue
        h = export_hash(nm)
        if h in table:
            collisions.setdefault(h, [table[h]]).append(nm)
        table[h] = nm
    return table, collisions


if __name__ == '__main__':
    table, collisions = build_table()
    print(f'corpus entries: {len(table)} unique hashes, collisions: {len(collisions)}')
    for c, names in list(collisions.items())[:5]:
        print(f'  collision {c:#x}: {names}')
    for h in [int(a, 0) for a in sys.argv[1:]] or [0xf42acf]:
        print(f'hash {h:#x} -> {table.get(h, "NO MATCH")}')
    # sanity: the function itself
    for nm in ['NtDeviceIoControlFile', 'NtCreateFile', 'NtReadFile',
               'NtWaitForSingleObject', 'ntdeviceiocontrolfile']:
        print(f'  {nm}: {export_hash(nm):#x}')
