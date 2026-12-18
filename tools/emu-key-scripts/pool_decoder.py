#!/usr/bin/env python3
"""pool_decoder.py - fully offline decoder for the libvlc.dll stealer string/payload pool.

Reconstructs the 5-stage pipeline that stealer main (0x1006961a) applies to the
48-chunk pool container assembled from .rdata at base 0x100ae888, without any
emulation. Every stage is transcribed from /tmp/recon4.asm and validated
byte-exact against Unicorn ground truth (emu35.py, natural execution path).

Pipeline (all addresses are libvlc.dll VAs, image base 0x10000000):
  1. CHUNK ASSEMBLY   0x1007434e  consumer of keytable slots 1..48
        cmp ecx,0x31 ; edi=[esp+ecx*8+0x20] (offset) ; ebx=[esp+ecx*8+0x24] (len)
        lea eax,[ebx+edi] ; cmp eax,0x1b3db1 ; jae fail ; call 0x10096ad0 (copy)
      Slot 0 is clobbered scratch and is skipped. The 48 valid (offset,length)
      pairs concatenate to exactly 0xaca00 bytes.
  2. FIXED TRANSFORM  per byte (family of 0x1007479e):
        out[i] = ror8((raw[i] + 0x60) * 0xf3 & 0xff, 5)
      (k1=0x60, k2=0xf3, ror=5) - unique solution found by exhaustive search,
      matches the emu35 pre-XOR buffer over all 0xaca00 bytes.
  3. ROLLING-HASH GATE 0x100747c1-0x10074807: verifies the transformed buffer
      against hash context descriptors that point INTO the genuine libvlc.dll
      image (loaded at 0x30000000 as libvlcdatutosi.dll) - anti-replacement
      binding. Captured verdict constants: hashA=0x93b5f134 hashB=0x67af4957.
      The custom rolling-hash algorithm itself is not reimplemented; the two
      captured 32-bit words are the seed material for stage 4. A replaced or
      patched DLL yields different descriptor bytes and therefore a different
      keystream - the pool is cryptographically bound to the host DLL.
  4. KEYSTREAM XOR 0x10074e75-0x10074f49, per 8-byte block (counter ecx=0,1,2..):
        prod = A*ecx (64-bit); t0 = lo(prod) ^ hashA
        t1  = ((B*ecx) + hi(prod)) ^ hashB
        u = (t1<<1 | t0>>31); v = t1>>31
        t0 ^= u; w2 = v ^ t1
        p = t0*C (64-bit); s = hi(p) + lo(t0*D) + lo(w2*C)
        c1 = s ^ (s>>27); d1 = (s<<5 | lo(p)>>27); t0' = lo(p) ^ d1
        p3 = t0'*F (64-bit); K1 = hi(p3) + lo(t0'*E) + lo(c1*F)
        K0 = (K1>>1) ^ lo(p3)
        keystream block = LE32(K0) || LE32(K1)
      Constants (captured at 0x10074ec1 in emu35, natural path):
        A=0x65132393 B=0x6eca096b C=0x6f936943 D=0xd28f49bc
        E=0x8367dc5b F=0x2f88e121 hashA=0x93b5f134 hashB=0x67af4957
      Validated byte-exact over the full 0xaca00-byte keystream.
  5. 3-ROUND PER-BYTE TRANSFORM 0x100751ea-0x100752ab; round params produced by
      a splitmix-style cascade + mod-7 helper 0x10095bc0 (cl = (x mod 7)+1,
      ebx low three bytes forced odd). Captured round params:
        round 1: cl=6 ebx=0xf8790903
        round 2: cl=4 ebx=0x504f37e9
        round 3: cl=3 ebx=0x9a1b1beb
      Per byte: al = ror8(al, cl); al = (al - bl) & 0xff; store;
      key evolution: bl = ((bl * bh) & 0xff + (ebx >> 16 & 0xff)) & 0xff
      with bl = ebx & 0xff, bh = (ebx >> 8) & 0xff at round start.

Output: the pool decodes to an embedded 32-bit PE (0xaca00 bytes), disproving
the earlier "payload not embedded" verdict.

Usage:
  python3 pool_decoder.py [--image /tmp/dump_image.bin] [--chunks pool_chunks.json]
                          [--outdir .] [--reference /tmp/emu35_pool_decoded.bin]
"""
import argparse
import json
import math
import os
import struct
import sys

IMAGE_BASE = 0x10000000
POOL_BASE_VA = 0x100AE888
EXPECTED_TOTAL = 0xACA00
BOUND = 0x1B3DB1

# stage 2
FIXED_K1 = 0x60
FIXED_K2 = 0xF3
FIXED_ROR = 5

# stage 3 captured verdict words (see module docstring)
HASH_A = 0x93B5F134
HASH_B = 0x67AF4957

# stage 4 PRNG constants
PRNG_A = 0x65132393
PRNG_B = 0x6ECA096B
PRNG_C = 0x6F936943
PRNG_D = 0xD28F49BC
PRNG_E = 0x8367DC5B
PRNG_F = 0x2F88E121

# stage 5 round params (cl, ebx), in application order
ROUNDS = [
    (6, 0xF8790903),
    (4, 0x504F37E9),
    (3, 0x9A1B1BEB),
]

EXPECTED_SHA256 = "df9a5f17615a39dedfc4d596f7ac18e5ee100c94d71d8391e1e20c9ed9204992"

M32 = 0xFFFFFFFF
M64 = 0xFFFFFFFFFFFFFFFF


def ror8(v, n):
    n &= 7
    return ((v >> n) | (v << (8 - n))) & 0xFF


def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


# ---------------------------------------------------------------- stage 1
def load_chunks(path):
    with open(path) as fh:
        entries = json.load(fh)
    valid = [(s, o, l) for (s, o, l) in entries if s != 0]
    valid.sort(key=lambda e: e[0])
    total = sum(l for _, _, l in valid)
    if total != EXPECTED_TOTAL:
        raise SystemExit(f"gate FAIL: chunk lengths sum to {hex(total)}, expected {hex(EXPECTED_TOTAL)}")
    return valid


def assemble_chunks(image, chunks):
    base_off = POOL_BASE_VA - IMAGE_BASE
    out = bytearray()
    manifest = []
    for slot, off, ln in chunks:
        raw = image[base_off + off: base_off + off + ln]
        if len(raw) != ln:
            raise SystemExit(f"gate FAIL: chunk slot {slot} read {len(raw)}/{ln} bytes at raw offset {hex(off)}")
        manifest.append({"slot": slot, "raw_offset": off,
                         "raw_va": POOL_BASE_VA + off, "length": ln,
                         "out_offset": len(out)})
        out += raw
    return bytes(out), manifest


# ---------------------------------------------------------------- stage 2
def fixed_transform(buf):
    tbl = bytes(ror8(((i + FIXED_K1) * FIXED_K2) & 0xFF, FIXED_ROR) for i in range(256))
    return buf.translate(tbl)


# ---------------------------------------------------------------- stage 4
def block_key(ecx):
    prod = (PRNG_A * ecx) & M64
    p_lo = prod & M32
    p_hi = (prod >> 32) & M32
    t0 = p_lo ^ HASH_A
    t1 = (((PRNG_B * ecx) & M32) + p_hi) & M32
    t1 ^= HASH_B
    u = ((t1 << 1) | (t0 >> 31)) & M32
    v = t1 >> 31
    t0 ^= u
    w2 = v ^ t1
    p = (t0 * PRNG_C) & M64
    p_lo = p & M32
    p_hi = (p >> 32) & M32
    s = (p_hi + ((t0 * PRNG_D) & M32) + ((w2 * PRNG_C) & M32)) & M32
    c1 = (s ^ (s >> 27)) & M32
    d1 = ((s << 5) | (p_lo >> 27)) & M32
    t0 = p_lo ^ d1
    c1 = (c1 * PRNG_F) & M32
    p3 = (t0 * PRNG_F) & M64
    p3_lo = p3 & M32
    p3_hi = (p3 >> 32) & M32
    k1 = (p3_hi + ((t0 * PRNG_E) & M32) + c1) & M32
    k0 = ((k1 >> 1) ^ p3_lo) & M32
    return k0, k1


def keystream(length):
    out = bytearray()
    i = 0
    while i < length:
        k0, k1 = block_key(i // 8)
        out += struct.pack("<II", k0, k1)
        i += 8
    return bytes(out[:length])


def keystream_xor(buf):
    ks = keystream(len(buf))
    return bytes(a ^ b for a, b in zip(buf, ks)), ks


# ---------------------------------------------------------------- stage 5
def round_transform(buf, cl, ebx):
    bl = ebx & 0xFF
    bh = (ebx >> 8) & 0xFF
    kadd = (ebx >> 16) & 0xFF
    out = bytearray(len(buf))
    for i, b in enumerate(buf):
        v = ror8(b, cl)
        v = (v - bl) & 0xFF
        out[i] = v
        bl = (((bl * bh) & 0xFF) + kadd) & 0xFF
    return bytes(out)


def three_rounds(buf):
    for cl, ebx in ROUNDS:
        buf = round_transform(buf, cl, ebx)
    return buf


# ---------------------------------------------------------------- gates
def sha256_hex(data):
    import hashlib
    return hashlib.sha256(data).hexdigest()


def parse_pe_head(buf):
    if buf[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    if e_lfanew + 4 > len(buf) or buf[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        return {"mz": True, "pe_sig": False, "e_lfanew": e_lfanew}
    machine, nsec = struct.unpack_from("<HH", buf, e_lfanew + 4)
    ehdr = struct.unpack_from("<I", buf, e_lfanew + 40)[0]  # SizeOfHeader... placeholder
    return {"mz": True, "pe_sig": True, "e_lfanew": e_lfanew,
            "machine": hex(machine), "num_sections": nsec}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default="/tmp/dump_image.bin")
    ap.add_argument("--chunks", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "pool_chunks.json"))
    ap.add_argument("--outdir", default=os.path.dirname(os.path.abspath(__file__)))
    ap.add_argument("--reference", default="/tmp/emu35_pool_decoded.bin")
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    gates = {}

    image = open(args.image, "rb").read()
    chunks = load_chunks(args.chunks)
    gates["chunk_total_0xaca00"] = True

    raw, manifest = assemble_chunks(image, chunks)
    gates["assemble_size"] = len(raw) == EXPECTED_TOTAL
    print(f"[stage1] assembled {hex(len(raw))} bytes from {len(chunks)} chunks")

    stage2 = fixed_transform(raw)
    print(f"[stage2] fixed transform done, head={stage2[:16].hex()}")

    stage4_in, ks = keystream_xor(stage2)
    print(f"[stage4] keystream XOR done, head={stage4_in[:16].hex()}")

    final = three_rounds(stage4_in)
    print(f"[stage5] 3-round transform done, head={final[:16].hex()}")

    gates["size"] = len(final) == EXPECTED_TOTAL
    gates["mz_signature"] = final[:2] == b"MZ"
    pe = parse_pe_head(final)
    gates["pe_signature"] = bool(pe and pe.get("pe_sig"))
    ent_before = entropy(raw)
    ent_after = entropy(final)
    gates["entropy_drop"] = ent_before > 7.9 and ent_after < 7.0
    digest = sha256_hex(final)
    gates["sha256_expected"] = digest == EXPECTED_SHA256

    ref_ok = None
    if os.path.exists(args.reference):
        ref = open(args.reference, "rb").read()
        ref_ok = ref == final
        gates["matches_emulation_ground_truth"] = ref_ok

    print(f"[gates] size={gates['size']} MZ={gates['mz_signature']} PE={gates['pe_signature']} "
          f"entropy {ent_before:.3f}->{ent_after:.3f} sha256={digest} ref={ref_ok}")

    with open(os.path.join(args.outdir, "pool_decoded.bin"), "wb") as fh:
        fh.write(final)

    for m in manifest:
        o = m["out_offset"]
        m["entropy_raw"] = round(entropy(raw[o:o + m["length"]]), 4)
        m["entropy_stage2"] = round(entropy(stage2[o:o + m["length"]]), 4)

    manifest_doc = {
        "base_va": hex(POOL_BASE_VA),
        "expected_total": hex(EXPECTED_TOTAL),
        "bound": hex(BOUND),
        "pipeline": {
            "stage2_fixed_transform": {"k1": hex(FIXED_K1), "k2": hex(FIXED_K2), "ror": FIXED_ROR},
            "stage3_hash_gate": {"hashA": hex(HASH_A), "hashB": hex(HASH_B),
                                 "note": "captured verdict words; hash covers pool + genuine-libvlc descriptors (anti-replacement binding); algorithm not reimplemented, not required"},
            "stage4_keystream_prng": {
                "A": hex(PRNG_A), "B": hex(PRNG_B), "C": hex(PRNG_C),
                "D": hex(PRNG_D), "E": hex(PRNG_E), "F": hex(PRNG_F),
                "hashA": hex(HASH_A), "hashB": hex(HASH_B),
                "block": "8 bytes/block, counter from 0; K0=LE first, K1=LE second",
                "validated": "byte-exact vs keystream_real.bin (0xaca00 bytes)",
            },
            "stage5_rounds": [{"cl": cl, "ebx": hex(ebx)} for cl, ebx in ROUNDS],
        },
        "gates": {k: (v if v is not None else "reference not found") for k, v in gates.items()},
        "entropy": {"assembled": round(ent_before, 4), "decoded": round(ent_after, 4)},
        "sha256_decoded": digest,
        "decoded_pe_header": pe,
        "chunks": manifest,
    }
    with open(os.path.join(args.outdir, "pool_manifest.json"), "w") as fh:
        json.dump(manifest_doc, fh, indent=1)

    ok = all(v for k, v in gates.items() if isinstance(v, bool))
    print(f"[result] {'ALL GATES PASS' if ok else 'GATE FAILURE'} -> {os.path.join(args.outdir, 'pool_decoded.bin')}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
