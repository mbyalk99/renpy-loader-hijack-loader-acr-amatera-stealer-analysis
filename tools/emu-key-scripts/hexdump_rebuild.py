#!/usr/bin/env python3
"""Rebuild a binary from a plain-text hex dump (the upload format used for
w83THiBYz.exe / recon4.bin): '#' lines are comments, remaining lines are
hex, no separators, 32 bytes (64 hex chars) per line.

Usage: python3 hexdump_rebuild.py <dump.txt> <out.bin>
Verifies against a '# sha256: ...' comment line in the dump when present."""
import sys, hashlib

def rebuild(src, dst):
    out = bytearray()
    expect = None
    with open(src) as f:
        for ln, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            if line.startswith('#'):
                low = line.lower()
                if 'sha256' in low:
                    tok = low.split('sha256')[1].lstrip(' :')
                    expect = tok.split()[0]
                continue
            try:
                out.extend(bytes.fromhex(line))
            except ValueError:
                print(f'line {ln}: bad hex: {line[:40]}...', file=sys.stderr)
                raise
    open(dst, 'wb').write(out)
    got = hashlib.sha256(out).hexdigest()
    print(f'{dst}: {len(out)} bytes, sha256 {got}')
    if expect:
        if got == expect:
            print('sha256 MATCHES the dump header')
        else:
            print(f'sha256 MISMATCH, expected {expect}', file=sys.stderr)
            sys.exit(1)
    return got

if __name__ == '__main__':
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    rebuild(sys.argv[1], sys.argv[2])
