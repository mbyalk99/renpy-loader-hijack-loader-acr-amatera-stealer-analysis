# DecodeStringCalls - decode the lazy string-decoder calls in pool_decoded.bin
# and annotate each call site with the plaintext as an end-of-line comment.
#
# Usage in Ghidra:
#   1. Open pool_decoded.bin in CodeBrowser.
#   2. Window -> Script Manager.
#   3. Click the "Add Script Directory" icon and select this ghidra-scripts folder
#      (or copy this file into %USERPROFILE%\ghidra_scripts).
#   4. Select DecodeStringCalls.py and press Run.
#   5. Read the console output: one line per decoded call site.
#
# Compatible with both Jython and PyGhidra (Python 3) script engines.
# Static analysis only - it never executes anything from the sample.
#@category SubQ
#@menupath Tools.SubQ.DecodeStringCalls

from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
from ghidra.program.model.pcode import PcodeOp

M32 = 0xffffffff

# decoder address -> transform kind
DECODERS = {
    0x417e73: 'add_xor',
    0x423666: 'add_bswap',
    0x41671b: 'xor_sub',
    0x40eff0: 'xor_bswap',
    0x423e09: 'add_xor_bswap',
    0x423eed: 'xor_sub_bswap',
    0x4227ce: 'xor_only',       # best effort: shift index is driven by noise fns
    0x423b1d: 'add_only',       # flattened control flow, same math
}


def m32(x):
    return x & M32


def prng(x):
    # FUN_00402393: hash used to seed the byte transform
    x = m32(x)
    u = m32(((x >> 16) ^ x) * 0x7feb352d)
    u = m32(((u >> 15) ^ u) * 0x846ca68b)
    return m32((u >> 16) ^ u)


def bswap(x):
    x = m32(x)
    return m32(((x & 0xff) << 24) | ((x & 0xff00) << 8) |
               ((x >> 8) & 0xff00) | (x >> 24))


def transform(kind, dw, p, seed):
    dw = m32(dw)
    if kind == 'add_xor':
        return m32((m32(dw + p)) ^ seed)
    if kind == 'add_bswap':
        return bswap(m32(dw + seed))
    if kind == 'xor_sub':
        return m32((dw ^ p) - seed)
    if kind == 'xor_bswap':
        return bswap(dw ^ seed)
    if kind == 'add_xor_bswap':
        return bswap(m32((m32(dw + p)) ^ seed))
    if kind == 'xor_sub_bswap':
        return bswap(m32((dw ^ p) - seed))
    if kind == 'xor_only':
        return m32(dw ^ seed)
    if kind == 'add_only':
        return m32(dw + seed)
    return 0


def decode(kind, dwords, seed, maxlen):
    p = prng(seed ^ 0x4b85ecb3)
    out = []
    for dw in dwords:
        v = transform(kind, dw, p, seed)
        for j in range(0, 32, 8):
            b = (v >> j) & 0xff
            if len(out) + 1 >= maxlen or b == 0:
                return out
            out.append(b)
    return out


def run():
    prog = currentProgram
    mem = prog.getMemory()
    listing = prog.getListing()
    decomp = DecompInterface()
    decomp.openProgram(prog)
    mon = ConsoleTaskMonitor()
    hits = 0
    skipped = 0
    for f in prog.getFunctionManager().getFunctions(True):
        res = decomp.decompileFunction(f, 60, mon)
        if not res.decompileCompleted():
            continue
        hf = res.getHighFunction()
        if hf is None:
            continue
        ops = hf.getPcodeOps()
        while ops.hasNext():
            op = ops.next()
            if op.getOpcode() != PcodeOp.CALL:
                continue
            inp = op.getInputs()
            if len(inp) < 7:
                continue
            tgt = inp[0]
            if not tgt.isConstant():
                continue
            dec_addr = tgt.getOffset()
            if dec_addr not in DECODERS:
                continue
            # CALL pcode: [0]=target, [1]=spacebase, [2..]=args
            # decoder(dst, blob, count, seed, maxlen)
            blob, count, seed, maxlen = inp[3], inp[4], inp[5], inp[6]
            if not (blob.isConstant() and count.isConstant() and
                    seed.isConstant() and maxlen.isConstant()):
                skipped += 1
                continue
            ba = blob.getOffset()
            n = int(count.getOffset())
            s = int(seed.getOffset())
            ml = int(maxlen.getOffset())
            dwords = []
            ok = True
            for i in range(n):
                d = mem.getInt(toAddr(ba + 4 * i))
                if d is None:
                    ok = False
                    break
                dwords.append(d)
            if not ok:
                skipped += 1
                continue
            txt = ''.join(chr(c) for c in decode(DECODERS[dec_addr], dwords, s, ml))
            call_addr = op.getSeqnum().getTarget()
            cu = listing.getCodeUnitAt(call_addr)
            if cu is None:
                continue
            msg = '=> "{}"'.format(txt)
            old = cu.getComment(1)  # CodeUnit.EOL_COMMENT
            cu.setComment(1, msg if not old else old + ' ' + msg)
            print('{}  decoder={}  blob={}  seed=0x{:x}  =>  "{}"'.format(
                call_addr, hex(dec_addr), hex(ba), s, txt))
            hits += 1
    decomp.dispose()
    print('---')
    print('decoded {} call sites, skipped {} (non-constant args)'.format(hits, skipped))


run()
