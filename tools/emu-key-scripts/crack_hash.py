POLY = 0xde31b805
def h(name):
    v = 0xf38e2509
    for b in (name.encode('latin1') if isinstance(name,str) else name):
        v ^= b
        for _ in range(8):
            v = ((v>>1) ^ POLY) & 0xffffffff if v & 1 else v >> 1
    return v

K = 0xd1ada724
TARGET = K ^ 0xffffffff
print(f'K={K:#010x}  target h={TARGET:#010x}')

words = set()
for line in open('apinames.txt', errors='ignore'):
    for w in line.split():
        if ':' in w or '_' == w[:1] and False: continue
        w = w.rstrip(':').strip(',;')
        if w and w.isascii(): words.add(w)
# remove garbage tokens
words = {w for w in words if not w.endswith('_') and w not in ('other','time','sleep','getpid','bind_','accept_','ntohl_')}
print('dictionary size:', len(words))

allnames = set()
for n in words:
    allnames.update([n, n.lower(), n.upper()])

found = sorted(n for n in allnames if h(n) == TARGET)
print('matches:', found)

# also search raw image / heap / plaintexts for the raw K dword and target dword
import struct
pats = [struct.pack('<I', K), struct.pack('<I', TARGET)]
for f in ['dump_image.bin','dump_heap.bin','recon4.bin','config_after.bin','pt_0.bin','pt_1.bin','pt_3.bin','pt_7.bin']:
    try: data = open(f,'rb').read()
    except: continue
    for p in pats:
        idx = data.find(p)
        cnt = 0
        while idx != -1:
            cnt += 1
            if cnt <= 3: print(f'{f}: {p.hex()} at offset {idx:#x}')
            idx = data.find(p, idx+1)
        if cnt: print(f'{f}: pattern {p.hex()} count={cnt}')
