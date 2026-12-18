# decode_from_file.py - independent decode of the lazy string blobs in pool_decoded.bin
# Reads the blob dwords straight from the file (read-only, never executed) and tries
# every known decoder transform, reporting which ones yield printable ASCII.
import struct

# SECURITY FIX (2026-12-18 audit): the original hardcoded a personal absolute
# path. Point this at your LOCAL, hash-verified rebuild of pool_decoded.bin.
# NEVER commit that binary - see TUTORIAL.txt "Never upload" list.
import os, sys
PATH = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), 'pool_decoded.bin')
data = open(PATH, 'rb').read()

IMAGE_BASE = 0x400000
# name, virtual_address (RVA), size_of_raw_data, pointer_to_raw_data  (from pe_parse.json)
SECTIONS = [
    ('.text',  0x1000, 0x6dc00, 0x400),
    ('.rdata', 0x6f000, 0x1fe00, 0x6e000),
    ('.data',  0x8f000, 0x18c00, 0x8de00),
    ('.rsrc',  0xd0000, 0xa00, 0xa6a00),
    ('.reloc', 0xd1000, 0x5600, 0xa7400),
]

def va_to_off(va):
    rva = va - IMAGE_BASE
    for _name, sva, rawsize, rawptr in SECTIONS:
        if sva <= rva < sva + rawsize:
            return rawptr + (rva - sva)
    raise ValueError(hex(va))

M32 = 0xffffffff

def prng(x):
    x &= M32
    u = (((x >> 16) ^ x) * 0x7feb352d) & M32
    u = (((u >> 15) ^ u) * 0x846ca68b) & M32
    return ((u >> 16) ^ u) & M32

def bswap(x):
    x &= M32
    return ((x & 0xff) << 24) | ((x & 0xff00) << 8) | ((x >> 8) & 0xff00) | (x >> 24)

def transform(kind, dw, p, seed):
    dw &= M32
    if kind == 'add_xor':       return (((dw + p) & M32) ^ seed) & M32
    if kind == 'add_bswap':     return bswap(dw + seed)
    if kind == 'xor_sub':       return ((dw ^ p) - seed) & M32
    if kind == 'xor_bswap':     return bswap(dw ^ seed)
    if kind == 'add_xor_bswap': return bswap(((dw + p) & M32) ^ seed)
    if kind == 'xor_sub_bswap': return bswap(((dw ^ p) - seed) & M32)
    if kind == 'xor_only':      return (dw ^ seed) & M32
    if kind == 'add_only':      return (dw + seed) & M32
    return 0

KINDS = ['add_xor', 'add_bswap', 'xor_sub', 'xor_bswap', 'add_xor_bswap', 'xor_sub_bswap', 'xor_only', 'add_only']

def decode(kind, dwords, seed, maxlen):
    p = prng(seed ^ 0x4b85ecb3)
    out = []
    for dw in dwords:
        v = transform(kind, dw, p, seed)
        for j in range(0, 32, 8):
            b = (v >> j) & 0xff
            if len(out) + 1 >= maxlen or b == 0:
                return bytes(out)
            out.append(b)
    return bytes(out)

# blob, dword count, seed, maxlen, decoder hinted by the decompiled call
CALLS = [
    (0x479e60, 4, 0x151c8673, 0xd,   'add_xor'),
    (0x479ca0, 3, 0xe7b7d00f, 9,     'add_xor_bswap'),
    (0x479ce0, 3, 0x4efee9c7, 0xc,   'add_xor_bswap'),
    (0x479d20, 3, 0x8e6d7155, 9,     'add_xor'),
    (0x479f20, 3, 0xa16f1053, 0xc,   'add_only'),
    (0x479f60, 3, 0xbd78a78b, 9,     'xor_bswap'),
    (0x479fa0, 1, 0xa745860f, 4,     'xor_only'),
    (0x479fe0, 4, 0x2129cfaf, 0x10,  'xor_sub'),
    (0x479ea0, 3, 0x147d4bd7, 9,     'xor_sub_bswap'),
    (0x479ee0, 1, 0x49b76779, 4,     'add_bswap'),
    (0x479ae0, 1, 0x6b99cf51, 2,     'add_xor'),
    (0x479b20, 1, 0xef3f1fc9, 2,     'add_xor'),
    (0x48eacc, 1, 0x5c7ab55f, 2,     'xor_bswap'),
    (0x48eb0c, 0x10, 0xfc359b91, 0x3d, '?'),
    (0x479aa0, 1, 0x782ff6b9, 2,     'add_bswap'),
    (0x479ba0, 2, 0x95bb6e7f, 8,     'add_bswap'),
    (0x48ea8c, 0xc, 0xc8378cb5, 0x30, 'add_only'),
    (0x48ea4c, 0xd, 0x83fc40af, 0x31, 'add_xor'),
    (0x479c20, 1, 0xc41ca5ef, 1,     'xor_bswap'),
    (0x479be0, 2, 0xeedc935, 2,      'xor_bswap'),
    (0x479de0, 3, 0x4b7b7c4f, 0xb,   'xor_sub'),
    (0x479e20, 1, 0x6ea3f657, 2,     'add_xor_bswap'),
    (0x479a60, 4, 0x76a00c7f, 0xd,   'xor_only'),
    (0x48a760, 3, 0xa84d55ed, 0xb,   'add_only'),
    (0x48a540, 2, 0x6b7deebd, 5,     '?'),
    (0x48a580, 3, 0x6abab357, 9,     '?'),
    (0x48a5c0, 4, 0x96d552a3, 0xf,   '?'),
    (0x48c99c, 4, 0x378b97b, 0x10,   '?'),
    (0x48c9dc, 4, 0xaa1dc1d3, 0x40,  '?'),
    (0x48c89c, 3, 0x4e06fe3b, 9,     '?'),
    (0x48c8dc, 5, 0xc2f88a93, 0x11,  '?'),
    (0x48c91c, 3, 0xcca3857b, 9,     '?'),
    (0x48c95c, 3, 0x473cc8b9, 9,     '?'),
    (0x48e510, 4, 0x466cc6df, 0xd,   '?'),
    (0x48e550, 2, 0xfb79bcff, 5,     '?'),
    (0x48e4d0, 0xe, 0x61ef81d7, 0x37, '?'),
    (0x48e798, 3, 0xec5fefff, 0xb,   '?'),
    (0x477c08, 5, 0xb2999f71, 0x12,  '?'),
    (0x477c48, 8, 0x52a00521, 0x1d,  '?'),
    (0x477c88, 6, 0x34caa791, 0x16,  '?'),
    (0x484a94, 4, 0xf1c4c8f9, 0x10, '?'),
    (0x484ad4, 4, 0x43b71bd9, 0xd,  '?'),
    (0x484b14, 3, 0x4c378a81, 9,    '?'),
    (0x484b54, 4, 0xfd0fa3dd, 0xf,  '?'),
    (0x484c14, 4, 0x14fb6649, 0xf,  '?'),
    (0x484c54, 3, 0x458a5717, 0xc,  '?'),
    (0x484cd4, 4, 0xa0814607, 0xe,  '?'),
    (0x484d14, 5, 0x971feb9d, 0x13, '?'),
    (0x484d54, 3, 0x63166dc5, 9,    '?'),
    (0x484d94, 4, 0x8304269f, 0xe,  '?'),
    (0x484dd4, 2, 0x8810bc79, 5,   '?'),
    (0x484e54, 2, 0x1f9d903f, 5,   '?'),
    (0x471398, 4, 0x15347595, 0xd, '?'),
    (0x48cc9c, 3, 0xd1d6cef7, 0xb,   '?'),
    (0x48cd1c, 5, 0x4adcd411, 0x14,  '?'),
    (0x48cd5c, 5, 0x37c57c7d, 0x14,  '?'),
    (0x48cddc, 5, 0xcc06cc2b, 0x14,  '?'),
    (0x48ce1c, 3, 0x5e360171, 0xc,   '?'),
    (0x48ce5c, 6, 0x8f0eb761, 0x17,  '?'),
    (0x48ce9c, 3, 0x7f5a207b, 10,    '?'),
    (0x48cedc, 5, 0x41d84b79, 0x14,  '?'),
    (0x48cf1c, 3, 0xf6ca97d3, 10,    '?'),
    (0x48d01c, 5, 0x3381e977, 0x14,  '?'),
    (0x48d0dc, 6, 0x36d71f13, 0x18,  '?'),
    (0x47a9d0, 3, 0x293e7d7d, 0x40,  '?'),
]

for blob, cnt, seed, ml, hint in CALLS:
    off = va_to_off(blob)
    dwords = list(struct.unpack('<%dI' % cnt, data[off:off + 4 * cnt]))
    print('blob=0x%x  hint=%-14s  maxlen=%d' % (blob, hint, ml))
    any_ok = False
    for k in KINDS:
        t = decode(k, dwords, seed, ml)
        if t and all(32 <= c < 127 for c in t):
            mark = ' <-- hint' if k == hint else ''
            print('    %-14s %r%s' % (k, t.decode(), mark))
            any_ok = True
    if not any_ok:
        print('    no printable result with known transforms')
