import struct, sys

M32 = 0xffffffff

def rol8(v, r):
    r &= 7
    return ((v << r) | (v >> (8 - r))) & 0xff

def gen_T(P, index):
    p0, p1, p2, p3 = P[0], P[1], P[2], P[3]
    ebp = (index * 7 + 13) & 0x1f
    esi = (index * 11 + 29) & 0x1f
    a1 = index & 0x1f
    a2 = (index + 19) & 0x1f
    M = (((p2 | (p1 << 8) | (p0 << 16)) | 1) * index) & M32
    B = (M + p3 * 0x25) & M32
    S0 = ((P[a1] + ((B >> 8) & 0xff)) & 0xff) | 1
    S1 = (P[ebp] + (B & 0xff)) & 0xff
    S2 = (P[a2] + ((B >> 24) & 0xff)) & 0xff
    S3 = ((P[esi] + ((B >> 16) & 0xff)) & 0xff) | 1
    return S0, S1, S3, S2

def xform_byte(ch, index, P):
    T0, T1, T2, T3 = gen_T(P, index)
    lo = ch & 0xf
    hi = (ch >> 4) & 0xf
    s = rol8((lo * T0 + T1) & 0xff, 3)
    r1 = s % 15
    v = (r1 + hi + 1) & 0xff
    u = rol8(((v & 0xf) * T2 + T3) & 0xff, 3)
    r2 = u % 15
    out_hi = (v << 4) & 0xf0
    out_lo = (r2 + ch + 1) & 0xf
    return out_hi | out_lo

def transform(buf, P):
    return bytes(xform_byte(b, i, P) for i, b in enumerate(buf))

if __name__ == '__main__':
    if len(sys.argv) >= 2 and sys.argv[1] == 'check':
        P = open('/tmp/config_P.bin', 'rb').read()[:32]
        before = open('/tmp/config_before.bin', 'rb').read()
        after = open('/tmp/config_after.bin', 'rb').read()
        calc = transform(before, P)
        match = sum(1 for a, b in zip(calc, after) if a == b)
        print(f'offline vs runtime: {match}/{len(after)} bytes match')
        if calc == after:
            print('EXACT MATCH - offline transform verified')
        else:
            for i, (a, b) in enumerate(zip(calc, after)):
                if a != b:
                    print(f'first mismatch at {i}: calc={a:02x} rt={b:02x}')
                    break
