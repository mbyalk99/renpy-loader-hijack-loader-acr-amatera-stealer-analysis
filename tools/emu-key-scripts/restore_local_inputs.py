#!/usr/bin/env python3
"""restore_local_inputs.py - rebuild the local working binaries from the
committed text dumps, hash-verified.

The repository never commits the live binaries (see the README warning); it
commits plain-text hex dumps and decoded artifacts. This script reproduces the
working set that the analysis scripts expect under /tmp/opencode/rebuilt:

  recon4.bin         trojanized libvlc.dll  5073d174...
  recon2.bin         genuine libvlc.dll     4fe0bcff...
  recon6.bin         genuine libvlccore.dll d55b5194...
  vlc_real.exe       genuine vlc.exe       4cc729b5...
  recon4_mapped.bin  recon4.bin mapped to its PE image layout
  pool_decoded.bin   the 707,072-byte stealer body  df9a5f17...

Plus /tmp/pt_0.bin (blob A plaintext) for emu37.

Usage: python3 analysis/emu/restore_local_inputs.py [--outdir /tmp/opencode/rebuilt]
"""
import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
EXPECT_PAYLOAD = 'df9a5f17615a39dedfc4d596f7ac18e5ee100c94d71d8391e1e20c9ed9204992'

DUMP_SOURCES = [
    ('recon4.bin', 'analysis/samples/drop_bytes/libvlc_exe_bytes.txt'),
    ('recon2.bin', 'analysis/samples/drop_bytes/libvlcdatutosi_exe_bytes.txt'),
    ('recon6.bin', 'analysis/samples/drop_bytes/libvlccore_exe_bytes.txt'),
    ('vlc_real.exe', 'analysis/samples/drop_bytes/w83THiBYz_exe_bytes.txt'),
]


def rebuild(src, dst):
    out = bytearray()
    expect = None
    with open(src) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            if line.startswith('#'):
                low = line.lower()
                if 'sha256' in low:
                    expect = low.split('sha256')[1].lstrip(' :').split()[0]
                continue
            out.extend(bytes.fromhex(line))
    got = hashlib.sha256(out).hexdigest()
    if expect and got != expect:
        raise SystemExit(f'{dst}: sha256 {got} != dump header {expect}')
    open(dst, 'wb').write(out)
    return got


def map_pe(path, out):
    d = open(path, 'rb').read()
    pe = struct.unpack_from('<I', d, 0x3c)[0]
    n = struct.unpack_from('<H', d, pe + 6)[0]
    oh = struct.unpack_from('<H', d, pe + 20)[0]
    imgsz = struct.unpack_from('<I', d, pe + 24 + 56)[0]
    hdr = struct.unpack_from('<I', d, pe + 24 + 60)[0]
    img = bytearray(imgsz)
    img[:hdr] = d[:hdr]
    for i in range(n):
        o = pe + 24 + oh + 40 * i
        vs, va, rs, ra = struct.unpack_from('<IIII', d, o + 8)
        img[va:va + rs] = d[ra:ra + rs]
    open(out, 'wb').write(img)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--outdir', default='/tmp/opencode/rebuilt')
    a = ap.parse_args()
    os.makedirs(a.outdir, exist_ok=True)

    for name, rel in DUMP_SOURCES:
        dst = os.path.join(a.outdir, name)
        sha = rebuild(os.path.join(REPO, rel), dst)
        print(f'[restore] {name:16s} {os.path.getsize(dst):>9} B  {sha}')

    mapped = os.path.join(a.outdir, 'recon4_mapped.bin')
    map_pe(os.path.join(a.outdir, 'recon4.bin'), mapped)
    print(f'[restore] recon4_mapped.bin (PE image layout)')

    r = subprocess.run([sys.executable, os.path.join(HERE, 'pool_decoder.py'),
                        '--image', mapped,
                        '--chunks', os.path.join(HERE, 'pool_chunks.json'),
                        '--outdir', a.outdir], capture_output=True, text=True)
    tail = [l for l in r.stdout.splitlines() if l.startswith('[gates]') or l.startswith('[result]')]
    print('\n'.join(tail))
    if r.returncode != 0:
        raise SystemExit('pool decode failed')

    payload = os.path.join(a.outdir, 'pool_decoded.bin')
    got = hashlib.sha256(open(payload, 'rb').read()).hexdigest()
    if got != EXPECT_PAYLOAD:
        raise SystemExit(f'payload sha256 {got} != {EXPECT_PAYLOAD}')
    print(f'[restore] pool_decoded.bin hash verified')

    shutil.copy(os.path.join(REPO, 'analysis/blobs/blob_A_5300_plain.bin'), '/tmp/pt_0.bin')
    print('[restore] /tmp/pt_0.bin (blob A plaintext)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
