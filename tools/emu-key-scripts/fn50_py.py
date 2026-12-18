import struct
HEAP = open('/tmp/emu37_dump_heap.bin','rb').read()
BASE = 0x40000000
def rd32(va): return struct.unpack('<I', HEAP[va-BASE:va-BASE+4])[0]
def rd8(va): return HEAP[va-BASE]
M = 0xffffffff
def dec32(va, x, a): return ((rd32(va) ^ x) + a) & M
C0   = dec32(0x403a0bcc, 0x32d0d9d3, 0x2a32000f)   # byte-adjust add const AND mixer C
K    = dec32(0x403a0bd0, 0x143a6c97, 0xe042ef52)   # start index
STEP = dec32(0x403a0bd4, 0x8287aa0c, 0x13c5aa0f)   # step
LO   = dec32(0x403a0be4, 0x21606fa0, 0xcef272ea)   # charset lo (signed cmp)
HI   = dec32(0x403a0bdc, 0x94899b73, 0x1dfef058)   # charset hi
TERM = (rd8(0x403a0be0) ^ 0xba) + 0x9b & 0xff
MASK = dec32(0x403a0be8, 0xabf75810, 0x189f849a)
print(f'C0={C0:#x} K={K:#x} STEP={STEP:#x} LO={LO:#x} HI={HI:#x} TERM={TERM:#x} MASK={MASK:#x}')

def mix(acc, b, variant, arg1, arg2, arg3):
    a2 = arg2 & MASK
    sh = lambda v, c: (v << (c & 31)) & M
    if variant == 0:
        acc = ((acc * arg1) & M) ^ b
        t = sh(acc, a2) | (acc >> ((C0 - a2) & 31))
        acc = arg3 ^ t
    elif variant == 1:
        acc = arg3 ^ (((acc * arg1) & M) ^ b)
        acc = sh(acc, a2) | (acc >> ((C0 - a2) & 31))
    elif variant == 2:
        acc = sh(acc, a2) | (acc >> ((C0 - a2) & 31))
        acc = arg3 ^ (((acc * arg1) & M) ^ b)
    elif variant == 3:
        acc = arg3 ^ (sh(acc, a2) | (acc >> ((C0 - a2) & 31)))
        acc = ((acc * arg1) & M) ^ b
    elif variant == 4:
        acc = arg3 ^ acc
        acc = ((acc * arg1) & M) ^ b
        acc = sh(acc, a2) | (acc >> ((C0 - a2) & 31))
    elif variant == 5:
        acc = arg3 ^ acc
        acc = sh(acc, a2) | (acc >> ((C0 - a2) & 31))
        acc = ((acc * arg1) & M) ^ b
    return acc

def fn50(name, seeds):
    arg0, arg1, arg2, arg3, arg4 = seeds
    nb = name if isinstance(name, bytes) else name.encode()
    if TERM not in nb: nb = nb + bytes([TERM])
    if arg4 > 5: arg4 = 0  # dispatch fall-through (0x4033911d -> 0x4033911f) = variant-0 body
    # scan for TERM starting at K step STEP within len
    i = K; found = -1
    while i < len(nb):
        if nb[i] == TERM: found = i; break
        i += STEP
    if found < 0 or found == len(nb): return None  # not-found fail path
    acc = arg0
    for i in range(K, found):
        b = nb[i]
        if LO <= b <= HI: b = (b + C0) & 0xff
        acc = mix(acc, b, arg4, arg1, arg2, arg3)
    return acc

if __name__ == '__main__':
    import itertools
    cases = [
        (b'RtlAllocateHeap',   (0xf1bd87d7, 0xa, 0xfa8d28ea, 0x0, 0x40335edf), 0x1a04b66f),
        (b'RtlReAllocateHeap', (0xf1bd87d7, 0xa, 0xfa8d28ea, 0x0, 0x4),        0x241f3919),
        (b'kernel32.dll',      (0x9ece0419, 0xf14147d1, 0x6, 0x39c3a330, 0x0), 0xdd33b19e),
    ]
    # as-logged order first
    for nm, seeds, want in cases:
        r = fn50(nm, seeds)
        print(f'{nm.decode():20s} as-logged -> {r if r is None else hex(r)} want {want:#x} {"OK" if r==want else "MISS"}')
    # permutation search: same permutation must hit ALL cases
    print('--- permutation search ---')
    for perm in itertools.permutations(range(5)):
        ok = all(fn50(nm, tuple(seeds[p] for p in perm)) == want for nm, seeds, want in cases)
        if ok:
            print('PERM MATCH:', perm, '-> arg order =', [f'logged[{p}]' for p in perm])
