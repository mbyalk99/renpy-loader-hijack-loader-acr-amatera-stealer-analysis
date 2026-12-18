# libvlc.dll trojanized VLC library — analysis artifacts

## Sample
- libvlc.dll (trojanized, Rust payload) sha256 5073d174752669b60a5b01d5653ab2736eaf1a66776d399c74448399ac5fa7af
- Genuine host vlc.exe 3.0.21 (renamed w83THiBYz.exe by loader) sha256 4cc729b554326ccc62205d46b95353dcb34cadf095b904e941814e902e0925b2

## Damage assessment (summary)
- Infection vector: trojanized VLC 3.0.21 bundle — genuine VLC binaries with
  a malicious libvlc.dll whose 314 exports forward to the renamed genuine
  library; VLC works normally while the payload rides along.
- Activation: first call to libvlc_new in a process whose environment passes
  the full anti-VM/anti-debug matrix (marker, firmware, PCI, timing, thread,
  module watchlist).
- Verified capabilities in the binary: AES-256-GCM config pipeline, custom
  hash-based API resolver, PEB/LDR reconnaissance, runtime API resolution
  (LoadLibrary*), self-checking config (91-chunk hashes + anti-tamper
  zeroing), process-injection machinery strings, NtDelayExecution sleep
  loops (defeats short sandboxes).
- Payload stage (stealer proper): **IS EMBEDDED** — a complete 32-bit PE
  (0xACA00 B, sha256 df9a5f17...9204992) is hidden in the .rdata pool
  behind a 5-stage decode pipeline (Phase 2B/2C, all gates pass). The
  embedded body contains the harvesting machinery (browser credential
  schema, App-Bound Encryption handling) but NOT its C2 endpoints or
  run-time target config — those still arrive from operator
  infrastructure at run time (Vidar v2 pattern). Sandboxes and
  VirusTotal never reach the pool decoder because the environment
  matrix never passes there. See "Embedded stealer body" below.

## Embedded stealer body (pool container — Phase 2B/2C)

The stealer proper is a full PE embedded in the outer libvlc.dll's
.rdata pool, assembled from 48 encoded chunks (base 0x100ae888) and
decoded offline by analysis/emu/pool_decoder.py.

Evidence chain (every step verified):
1. 48 (offset,length) chunk pairs from the keytable sum to exactly
   0xACA00 = expected-total [esp+0x620]; zero overlaps.
2. Fixed transform ror8((b+0x60)*0xf3,5) per byte.
3. Rolling-hash gate seeds the keystream from hashA=0x93b5f134 /
   hashB=0x67af4957, computed over the pool AND the genuine
   libvlcdatutosi.dll descriptors at 0x30000000 — the keystream is
   BOUND to the genuine host file (anti-replacement: swap the genuine
   DLL and the pool decodes to garbage).
4. 8-byte-counter keystream XOR with mixers A=0x65132393,
   B=0x6eca096b, C=0x6f936943, D=0xd28f49bc, E=0x8367dc5b,
   F=0x2f88e121 (PRNG transcribed byte-exact from the binary and
   re-validated in pure Python; A/B corrected via emu35 ground truth).
5. 3-round per-byte transform (6,0xf8790903),(4,0x504f37e9),
   (3,0x9a1b1beb).
All gates pass: size 0xACA00, MZ/PE signatures, entropy 8.000→6.103,
and byte-identity with the natural-path Unicorn ground truth (emu35).

Body facts (pe_parse.json / ep_resolution.md):
- PE32 EXE (not DLL), i386, imagebase 0x400000, SizeOfImage 0xd7000,
  5 sections; DllCharacteristics DYNAMIC_BASE+NX_COMPAT.
- Anti-forensic header: TimeDateStamp=0, Rich header absent, no
  Debug/CV (no PDB path), no overlay.
- Data directories: ONLY Resource + BaseReloc — no imports, no
  exports, no TLS, no IAT (imports_exports.txt). APIs are resolved at
  run time (PEB-walk + hash family, like the outer loader).
- Entry point RVA 0xce4e261d is OUTSIDE the image: a planted decoy.
  Brute-forced 2,332 candidates (583 key constants x {xor,add,sub}),
  zero in-image hits — the outer loader manual-maps the body and
  never consumes the PE-header EP (ep_resolution.md).
- Disguise: .rsrc VERSIONINFO claims Realtek "RtkAudioService.exe",
  "Realtek HD Audio Manager", 10.0.22631.4993; manifest
  Realtek.Audio.RtkAudioService; .data carries plaintext decoy audio-
  service log strings ("Initializing audio subsystem...", "Default
  device: Speakers (Realtek)", "Sample rate: 48000 Hz").
- Recovered harvesting schema (XOR-0x5A/0x4D string tables,
  config_findings.md): `logins`, `SQLite format 3`,
  `"password":"`, `"passwordValue":"`, JS/form-field types,
  `chrome-extension://`, and APP_BOUND/ENCRYPTED markers (Chromium
  App-Bound Encryption handling).

## Encryption (fully broken)
- AES-256-GCM, key (runtime-derived into .data @0x102e17a0):
  d94a2ad215e42d7562c0b62faca8aae0025abd71887a0dd8630a15180cc66a68
- Wire format: [12B nonce][16B GCM tag][ciphertext]
- Decryptor fn 0x10080d20; 8 calls / 4 unique blobs (5300, 458, 84, 380 B) - all authenticate
- Post-GCM anti-tamper: rolling multiply-hash over plaintext vs hardcoded constants; buffer zeroed on mismatch

## Loader chain (fully mapped)
1. `w83THiBYz.exe` (genuine VLC 3.0.21) loads trojanized `libvlc.dll`
   (314 exports forward to the renamed genuine library `libvlcdatutosi.dll`).
2. Hooked export `libvlc_new` -> trigger 0x100542ee.
3. Trigger decrypts config blob A (5300 B) with AES-256-GCM (key @0x102e17a0).
4. Integrity gates, all on the plaintext:
   - full-buffer rolling hash (init h1=0x5946f2a9 h2=0xafdb5310, consts
     0x06e0119b/0xa95fe907, final XOR 0xebe5bb65/0xd5ad08ac) @0x1001f0ee-0x1001f12c;
     mismatch -> zeroing loop 0x1001f137.
   - 91 per-chunk rolling hashes: chunk ends u32[91]@0x100ab308, starts @0x100ab750,
     expected (h1,h2) @0x100ab478 stride 8; parser 0x1001f194-0x1001f251.
     All 91 verified offline against the recovered plaintext (see blobs/blob_A_chunks).
5. Second obfuscation layer, in place: per-byte transform 0x100834da over all 5300 bytes.
   Per-index params from 0x10083447(index, P) with a 32-byte stack param block P:
   - B = ((P[2]|P[1]<<8|P[0]<<16)|1)*index + P[3]*0x25
   - S0=(P[index&31]+B1)|1, S1=P[(7i+13)&31]+B0, S2=P[(i+19)&31]+B3,
     S3=(P[(11i+29)&31]+B2)|1; T = S0|S1<<8|S3<<16|S2<<24
   - byte out = (((s%15)+(ch>>4)+1)&0xf)<<4 | ((u%15)+ch+1)&0xf
     with s=rol8((ch&0xf)*T0+T1,3), u=rol8((v&0xf)*T2+T3,3), v=(s%15)+(ch>>4)+1
   - Offline reimplementation verified 5300/5300 bytes vs emulation
     (analysis/emu/transform_offline.py, blobs/config_after.bin).
6. Binary config deserialized (0x10081ee5), nested sub-blobs decoded recursively
   (each with its own P block), producing the runtime tables below.

## Decoded config contents (blob A = environment/anti-VM matrix)
- Marker check: `C:\Zooec4` via GetFileAttributesW (kernel32) — IOC
- Module watchlist: vlc.exe, ntdll.dll, kernel32.dll, libvlc.dll,
  libvlcdatutosi.dll, libvlccore.dll, advapi32, user32, shell32, wininet,
  ws2_32, wintrust, crypt32, shlwapi, version, gdi32, ole32, oleaut32,
  winmm, userenv, netapi32, iphlpapi, dnsapi, psapi, dbghelp, secur32, mpr, shcore
- Anti-VM / anti-debug / anti-emulation check matrix (module+API pairs):
  - GetTickCount, QueryPerformanceCounter, GetThreadTimes, GetCurrentThreadId (timing)
  - NtDelayExecution (sleep-based, defeats short sandbox runs)
  - NtGetContextThread (debug-register / hardware breakpoint check)
  - NtQueryInformationProcess, NtQuerySystemInformation (anti-debug)
  - NtSetInformationThread / NtQueryInformationThread (thread hiding)
  - TlsAlloc/TlsGetValue/TlsSetValue/TlsFree
  - GetSystemFirmwareTable / EnumSystemFirmwareTables (SMBIOS/firmware VM detection)
  - NtOpenKey + \Registry\Machine\SYSTEM\CurrentControlSet\Enum\PCI,
    RegOpenKeyExW/RegEnumKeyExW/RegQueryValueExW/RegCloseKey (hardware fingerprint)
  - GetFileAttributesW + C:\Zooec4 (marker/already-infected check)
- Injection machinery (fragment-encoded table .rdata 0x10262000-0x10263200,
  decoded on demand): VirtualProtect, LoadLibrary, GetProcAddress,
  NtProtectVirtualMemory family, ZwSetInformation*, "datutosi.dll" —
  manual-mapping/API-resolution injection chain (dllhost.exe APC injection
  per family attribution; the decoded stealer body also carries a
  create-suspended SysWOW64 dllhost.exe + APC injector at 0x420630 -
  AMATERA_TRIAGE_LOG STEP 14).
- Full decoded string dump: config_decoded_heap.txt, strings_decoded_static.txt

## Stealer main 0x1006961a — launch path and runtime behavior (emu30)

### Launch chain (verified in emulation)
1. Hooked `libvlc_new` (0x100542ee) reads 0x102e217c = saved pointer to the
   ORIGINAL libvlc_new inside libvlcdatutosi.dll (0x300016d0, RVA 0x16d0 —
   genuine MSVC code, NOT a config pointer; earlier 'config-done flag'
   interpretation corrected).
2. Calls environment gate 0x10015e4a (TEB via fs:[edi]).
3. Once-latch: `lock cmpxchg ds:0x102e2178` (0 → 1 → 2; 2 = stealer main
   launched). Runs synchronously on the VLC thread that calls libvlc_new —
   no CreateThread in the IAT, no thread observed.
4. Calls stealer main 0x1006961a.

NOTE (correction): the DllMain-detach 'activation edge' reported earlier is
NOT an activation mechanism — it is benign Rust stdlib TLS cleanup
(lazy TlsAlloc with TlsFree-at-exit registration; heap name 'TlsFree' at
0x401c8c00, TLS slot init 0xffffffff = TLS_OUT_OF_INDEXES at 0x102e176c).

### What 0x1006961a does (full execution traced, 1885 executed blocks,
analysis/emu/stealer_main_exec_trace.txt)
1. Allocates a 0x1230-byte stack frame; first fragment-getter call
   (0x10012e2d, magic 0x2b74ee5b → .rdata src 0x100ae888) then ~600 magic
   constants stored into stack keytable slots [esp+0x10..0x11a4] — the
   fragment-decode key material for all subsequent string decodes.
2. Deserializes the environment-check sub-blobs (each GCM-plaintext →
   per-byte transform with its own P block → binary parse):
   - blob B (84 B, decrypted at 3 call sites): marker/already-infected check
     record(s) — path `C:\Zooec4` + case variants (Zooec4/ZOOEC4) +
     kernel32.dll + GetFileAttributesW (single marker entry verified in heap).
   - blob C (458 B, 2 call sites): module watchlist — vlc.exe/VLC.EXE,
     ntdll, kernel32, libvlc, libvlcdatutosi, libvlccore, advapi32, user32,
     shell32, wininet, ws2_32, wintrust, crypt32, shlwapi, version, gdi32,
     ole32, oleaut32, winmm, userenv, netapi32, iphlpapi, dnsapi, psapi,
     dbghelp, secur32, mpr, shcore (each with case variants).
   - blob D (380 B): anti-debug / anti-VM API set — NtQueryInformationProcess
     (12 decoded instances), NtSetInformationThread,
     NtQueryInformationThread, NtGetContextThread, NtDelayExecution,
     TlsAlloc/TlsGetValue/TlsSetValue/TlsFree, GetCurrentThreadId,
     GetThreadTimes, VirtualAlloc.
3. Builds HashMaps of the decoded tables (0x1007f000-region Rust map code,
   8-byte {ptr,len} entries).
4. Walks the PEB loader module list (111 entries examined in emu) matching
   watchlist names through the custom resolver 0x10088bcd
   (mode 0: CRC-style hash, poly 0xde31b805, test h(name)^K==0xffffffff;
    mode 1: case-insensitive compare via callback 0x10097050 — 461 compares,
    47 manual GetProcAddress entries, 34 module lookups incl. decoy name
    '\xab\xadrnel32.dll').
5. Resolves LoadLibraryW / LoadLibraryA / GetFileAttributesW by scanning the
   kernel32 export table (22 exports resolved).

### API surface (hard IAT, 94 slots at 0x100a7000 — analysis/emu/iat_map.json)
All kernel32 (heap, TLS, SRW, module, env, console, file — including
CreateFileW, CreateMutexA, WriteFile, VirtualProtect, FindFirstFileExW) +
libvlcdatutosi!libvlc_audio_output_device_list_release + ntdll
(RtlNtStatusToDosError, NtWriteFile). NO networking imports — wininet/ws2_32
usage is resolved at runtime by hash only after the environment matrix passes.

### Behavioral verdict on the emulated run
The stealer main completed initialization and full environment
re-verification (watchlist HashMaps + LDR walk + API resolution) and then
returned cleanly without a single file/network/process API call: in the
emulated environment the action stage is unreachable by design. Everything
before the payload stage is verification; the payload stage (network C2,
file harvesting, injection) only proceeds on a real victim machine where the
whole matrix passes and live C2 config is obtained.

### What is and is NOT embedded
- EMBEDDED: environment-gating config only (marker check, module watchlist,
  anti-debug/anti-VM API matrix), injection machinery strings
  (VirtualProtect, LoadLibrary, GetProcAddress, NtProtectVirtualMemory,
  ZwSetInformation*, "datutosi.dll") and the AES-256-GCM config pipeline.
- EMBEDDED (Phase 2B/2C): the stealer BODY itself — a complete 32-bit PE
  (0xACA00) with browser credential harvesting schema (logins / SQLite
  format 3 / password / passwordValue / chrome-extension:// /
  APP_BOUND+ENCRYPTED) behind single-byte-XOR string tables, disguised as
  Realtek RtkAudioService.exe.
- STILL NOT EMBEDDED (in body OR outer DLL): no browser/wallet/messenger
  target list, no file-extension list, no C2 URL/domain/IP, no mutex
  name, no user-agent, no "dllhost" string anywhere (checked the full
  heap dump, all decoded strings, and the embedded body incl. brute
  single-byte-XOR passes). The steal-target config and C2 endpoints
  must be supplied by the operator infrastructure at run time
  (consistent with Vidar v2, which pulls its working config from the C2
  panel). The C2 tester.technologytorg.com and dllhost.exe APC injection in
  the attribution below come from public research on this kit's family, not
  from strings inside this sample.

- Family attribution (public research): Vidar-style stealer delivered via a
  Rhadamanthys-style loader toolkit; C2 previously observed at
  tester.technologytorg.com; injected into dllhost.exe via APC; Chromium
  App-Bound Encryption bypass for browser credentials. This sample is a
  different (32-bit, forwarding-export, AES-256-GCM) generation of that kit.

### Token/session search verdict (full-heap string sweep)
Question: "we havent seen any search for tokens or sessions" — is the
stealer's targeting logic in the sample at all?

Method: exhaustive printable-run extraction over the complete post-run heap
dump (32 MB @ 0x40000000, emu30 full pass 0) plus the 38 MB image dump and
stack, ASCII and UTF-16, min length 4; 2,758 runs found in the heap, 1,976
unique; encrypted-noise runs filtered by character-class heuristic. Every
remaining meaningful string was inventoried (heap_head < 0x20000, module-list
region 0x1c0000-0x1c6000, and all regions to end of heap).

Result — the COMPLETE runtime string universe is:
1. Module names (28, x4 case variants each): kernel32, ntdll, vlc.exe,
   libvlc.dll, libvlcdatutosi.dll, libvlccore.dll, advapi32, user32, shell32,
   wininet, ws2_32, wintrust, crypt32, shlwapi, version, gdi32, ole32,
   oleaut32, winmm, userenv, netapi32, iphlpapi, dnsapi, psapi, dbghelp,
   secur32, mpr, shcore.
2. API names (built char-by-char by the string engine at ret=0x10088717):
   LoadLibraryA/W, GetFileAttributesW, GetTickCount,
   QueryPerformanceCounter, GetThreadTimes, GetCurrentThreadId,
   TlsAlloc/Get/Value/Set/Free, NtDelayExecution, NtQuerySystemInformation,
   NtQueryInformationProcess, NtQueryInformationThread,
   NtSetInformationThread (thread hiding from debuggers),
   NtGetContextThread (debug-register check), NtOpenKey,
   RegOpenKeyExW/RegEnumKeyExW/RegQueryValueExW/RegCloseKey,
   GetSystemFirmwareTable, EnumSystemFirmwareTables, VirtualAlloc.
3. Registry paths: SYSTEM\\CurrentControlSet\\Enum\\PCI via
   \\Registry\\Machine\\... (PCI hardware fingerprinting for VM detection).
4. Marker path C:\\Zooec4 (+case variants) for the already-infected check.
5. Export hook targets: libvlc_new from libvlcdatutosi.dll.

ZERO occurrences of: token, session, cookie, wallet, Login Data, Local
State, password, Discord, Telegram, Steam, Chrome/Firefox/Edge/Opera/Brave,
AppData, %TEMP%, autofill, history, extension, vault, mnemonic, seed,
credit, keylog, screenshot, clipboard, http(s)://, ws(s)://, POST/GET, and
any other steal-target vocabulary. Also zero occurrences of the loader's
child-process names (forfiles/conhost/svchost/dllhost/cmd.exe/powershell/
mshta/rundll32/schtasks/.bat/--headless).

Interpretation: every string the loader decodes before the payload stage is
ENVIRONMENT-VERIFICATION infrastructure (fingerprinting, anti-debug,
anti-VM, marker check) plus module-preparation (network stack wininet/ws2_32
loaded and ready, VirtualAlloc/VirtualProtect injection machinery). The
steal-target definitions (which tokens, sessions, wallets, cookies to grab)
are NOT in the binary, NOT in the decrypted config, and NOT in runtime
memory at this stage. They arrive from the C2 panel after the handshake, as
Vidar v2 / Amatera / Lumma tasking works in 2025-26. This is now proven
three independent ways: static image scan, decoded config plaintexts, and
full post-execution heap sweep.

## Getter/string layer (fully mapped offline)

The obfuscated string layer is now decoded statically, without running the
sample: 420 state-machine getters, 336 direct call sites, and the stealer
main keytable are all resolved. Artifacts: `emu/decode_stealer_strings.py`
(rewritten), `emu/getter_map_full.json`, `emu/keytable_extract.json`,
`emu/pool_chunks.json`, `emu/getter_unresolved.txt`.

### Getter design (verified)

Each getter is a pure function of (ECX = anchor, EDX = magic):

    entry:  push edi; push esi; mov eax,ecx       ; EAX = anchor
            mov ecx,<init_state>; xor esi,esi
            ... obfuscated state machine, each state mutates EDX by one
            op (not / rol+xor / shr+xor / xor imm / sub) ...
    exit:   movzx ecx,dx ; add eax,ecx ; ret       ; EAX = anchor + u16(f(magic))

Call-site shape (canonical):

    lea  ecx, ds:<anchor>              ; anchor in image (often .rdata,
                                       ; sometimes .text tail — anchors are
                                       ; bases that only need +u16 to land
                                       ; in .rdata)
    mov  DWORD PTR [scratch], imm32    ; magic (c7 /0)
    mov  edx, [scratch]
    call <getter>                      ; E8 rel32

### Resolution results

- 420 getters found via signature `89 c8 b9 <imm32> 31 f6` (entry = sig - 2).
- 336 direct E8 call sites across 248 getters.
- **290/336 sites (86%) resolved** to (anchor, magic, src) by three passes:
  whole-function emulation, per-site window emulation, and a new pure-static
  operand extractor (nearest c7-imm store = magic, nearest `lea ecx,ds:` =
  anchor, then pure getter emulation; validated by src ∈ .rdata). 214
  distinct magics resolved; src range 0x100a75d3..0x1026b117 (227 in the env
  region, 49 in the injection table, 14 in the pool).
- 46 sites unresolved (listed with raw bytes in `emu/getter_unresolved.txt`):
  45 are inside Rust runtime helpers where the anchor is computed at runtime
  (stack/heap pointers), 1 has no in-range src for any magic candidate. No
  plaintext is fabricated for these.
- Bug notes for reproduction: recon4.asm truncates displayed instruction
  bytes at 7, so instruction lengths must come from address deltas; Unicorn
  `emu_start(start, until)` stops BEFORE the code hook at `until`, so use
  `until+insn_len`; fresh Unicorn instances per window (a desynced window can
  corrupt cached segment descriptors).

### Stealer main keytable 0x102e2178-frame — role fully identified

The ~600-entry keytable at [esp+0x10..0x11a4] in stealer main's frame
(post-alloca esp = 0x27edc0 in emu30/emu32 layout; full 561-slot dump in
`emu/keytable_extract.json`) is NOT a magic list. Its first 49 slots are
consumed at 0x1007434e as **(offset, length) chunk pairs**:

    cmp  ecx,0x31                     ; 49 entries
    mov  edi,[esp+ecx*8+0x20]         ; offset
    mov  ebx,[esp+ecx*8+0x24]         ; length
    lea  eax,[ebx+edi] ; cmp eax,0x1b3db1 ; jae fail   (bounds)
    ...  call 0x10096ad0              ; copy chunk from base + offset

- Base = the first getter result at [esp+0xc] = **0x100ae888** (site
  0x10069647, magic 0x2b74ee5b — matches the documented ground truth).
- The 48 valid pairs (entry 0 is the loop-counter-clobbered scratch slot)
  sum to exactly **0xaca00 bytes**, matching the expected-total check
  against [esp+0x620] = 0xaca00. Layout in `emu/pool_chunks.json`.
- Bound 0x1b3db1 = 0x100ae888 + 0x1b3db1 = 0x10262639 — the pool ends
  exactly at the injection-table start. The copied chunks are then decoded
  by the per-byte transform loops (0x1007479e family:
  `al = (al + k1) * k2 ror cl`), the same transform family already
  reimplemented and verified in `transform_offline.py`.
- The remaining 512 keytable slots (>= 0x1000000 values, 419 of them) are
  disjoint from all 214 getter magics (overlap: 1) — consistent with
  per-chunk transform key material, consumed by the chunk-decode phase.
  This drives the pool decoder upgrade (next phase).

## Hash resolver (fully broken)

The payload never uses the hard IAT for its dynamic lookups. It has a custom
GetProcAddress replacement at 0x10088bcd reached from 56 direct call sites
plus three wrapper helpers (0x1008ac01, 0x1008ac96 — 20 callers,
0x1008aa47). Each lookup passes a small tag struct and is dispatched on its
first word:

- **Mode 0 — name compare** (dominant, 54/56 sites): iterates the module's
  export names and compares case-insensitively (callback 0x10097050, flags
  0x60000020) against a runtime-decoded string.
- **Mode 1 — hash** (exactly ONE static site, 0x100896fa): CRC-style hash
  over the export name, init 0xf38e2509, per-byte XOR, 8 reflected rounds,
  poly 0xde31b805, final `not`; implemented at 0x1008abbd. Match test:
  `h(name) ^ K == 0xffffffff`.
- **Mode 2 — ordinal** (same helper): low decoy ordinals 0x101/0x201
  computed from the name length — never a real resolution path.

Brute-forcing the single hash constant K = 0xd1ada724 (h = 0x2e5258db)
against a ~1,300-name API dictionary (apinames.txt) yields exactly one
match: **LoadLibraryA**. The constant appears in the image once (at the tag
site). So the only API hidden by hash is the module-loading primitive:

1. Decode module name from a .rdata fragment.
2. PEB InLoadOrderModuleList walker 0x100888c3 (fs:[0x30] via opaque
   0xd720849f-0xd720846f arithmetic) checks whether the module is already
   loaded, comparing BaseDllName case-insensitively.
3. If absent: hash-resolve LoadLibraryA and call it with the decoded name.

Runtime capture (emu30 pass 0) confirms the stage-1 surface: the resolver
fetched LoadLibraryA, LoadLibraryW and GetFileAttributesW from kernel32 and
libvlc_new from the genuine VLC DLL (0x30025394). No networking, crypto,
browser or exfil API is statically resolvable — those names live only in
the fragment system and are assembled after the anti-VM gate passes.

Artifacts: emu/scan_tags.py (site classifier), emu/crack_hash.py (hash
implementation + K brute-force), emu/apinames.txt (dictionary).

## Second loader on the host: RenPy/Amatera chain (user-provided screenshots)

The user also provided reconstructed decompilation screenshots of a
**RenPy Loader** stage (`script.pycRECONSTRUCTED.py`, from a fake
Ren'Py game drop - a separate dropper from the VLC side-load, matching
Malwarebytes' July 2026 report "Fake games spread stealers with RenPy
Loader, MSBuild and EtherHiding" which delivers Amatera Stealer).

Screenshot-to-report correlation:

| Reconstructed code | RenPy Loader behavior (Malwarebytes) |
|---|---|
| `extract_and_run()`, ZIP with `password` | XOR-decrypts `data/j3lpTcg7kBRN.E3` (key `A50YyY1`) to a ZIP, extracts to random `%TEMP%\\tmp-{5 digits}-{12 chars}` |
| `secret = b'8180341d0c6d48C8821340204F92766e'` | the config XOR key for `data/.GEg` (config holds the ZIP password + settings) |
| `check_env()` | `sys_config.is_sandboxed()` - exits if sandbox detected |
| `elink()` / `call_link()` | sends MAC address + campaign ID to the tracking site `analyticstrack-pzh.click` |
| `.bat` / `.cmd` / `.lnk` handling, `os.rename` | `forfiles.exe /p %TEMP%\\tmp-... /m <file> /c "cmd /c ren @file X.bat && call X.bat"` (T1202) |
| `subprocess.Popen`, `creationflags 0x08000000` | CREATE_NO_WINDOW; the BAT relaunches itself via `conhost.exe --headless cmd.exe /c` (T1218) |
| `run_program()`, `bot_name`, `gate_pw`, thread | final in-memory stage dispatch |

The extracted BAT chain then: sets `MSBUILDENABLEALLPROPERTYFUNCTIONS=1`,
runs `%WINDIR%\\Microsoft.NET\\Framework\\v4.0.30319\\MSBuild.exe` on
`Nancy.csproj` (trojanized Nancy .NET library, custom 23-opcode bytecode
VM), loads `GollopDevest.dll` which fetches its C2 via **EtherHiding**
(`eth_call` to `bsc-dataseed.binance.org`, contract
`0x328a1fadff154290f0ce1389a4e633698cdfdaa7`), downloads PavinWide
(anti-analysis) + WPA.exe = **Amatera Stealer** (C2
`login.orbitalframework.cc`).

This explains the host-observed forfiles/conheadless processes from the
previous section. Key implication: the machine was hit by **two separate
infostealer droppers** - the trojanized-VLC Vidar-generation loader
(analyzed in this repo) and a RenPy/Amatera chain. IOC domains worth
checking in logs/DNS: `downpro.net`, `getgamerfree.com`, `fullgames.digital`,
`filemodo.xyz`, `storage*.cfd`, `cloud0*.cfd`, `host*.cfd`,
`analyticstrack-pzh.click`, `login.orbitalframework.cc`. Also check for
leftovers: `%TEMP%\\tmp-\\d{5}-*` folders, `Nancy.csproj`, `:Zone.Identifier`
ADS writes, and the machine's MAC address being known to the attackers
(it was reported to the tracking site).


## Detection signatures

`vlc_stealer.yar` contains two rules built from the recovered internals:

- `Trojan_libvlc_VidarGen_RustLoader` - structural + code signature:
  32-bit PE, 2-5 MB, >300 exports including both `DllMain` and
  `libvlc_new`, the recovered hash constants (init 0xf38e2509 /
  poly 0xde31b805), the LoadLibraryA hash constant 0xd1ada724, and the
  PEB-context magic 0xc2e176de.
- `Trojan_libvlc_config_blobs` - embedded AES-256-GCM config blob key
  material.

Validated: matches the trojanized libvlc.dll, no match on official
vlc.exe, libvlc.dll, libvlccore.dll (VLC 3.0.21).

## Pristine-file verification (which of the 4 files is actually malicious)

All four components were verified against the official VLC 3.0.21 win32
package (download.videolan.org, `vlc-3.0.21-win32.zip`):

| File on disk | SHA-256 | Verdict |
|---|---|---|
| vlc.exe (w83THiBYz.exe) | `4cc729b5...0925b2` | **Identical to official** — clean, Authenticode intact (VideoLAN, DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1, signed 2024-06-08, valid to 2027-06-08) |
| libvlccore.dll | `d55b5194...2a33107` | **Identical to official** — clean |
| libvlcdatutosi.dll | `4fe0bcff...542a10c` | **Identical to official libvlc.dll** — clean, just renamed |
| libvlc.dll | ~3 MB | **The only malicious file** |

So the infection is a pure DLL side-load: the attacker renamed the genuine
libvlc.dll to libvlcdatutosi.dll and dropped the trojan in its place. The
pristine signed vlc.exe loads `libvlc.dll` by name and gets the trojan.

Structural diff, official vs trojan libvlc.dll:

- Official: 185,224 bytes, 12 sections, 316 exports.
- Trojan: ~3,031,040 bytes, 5 sections, **all 316 genuine exports preserved
  (forwarding chain to libvlcdatutosi.dll) + one added export: DllMain**.
- Added payload: .text 0xa5a3f (~678 KB obfuscated 32-bit Rust, entropy
  6.999) + .rdata 0x23930f (~2.3 MB fragment pool, entropy 6.337).
- No plaintext-embedded PEs (MZ+PE carve: 0 hits outside the DOS header),
  no HijackLoader-style 3-bit/LZNT1 containers, no overlay payloads — every
  hidden payload is inside the obfuscated .text/.rdata and the 4 AES-256-GCM
  config blobs analyzed above.

## Behavioral attribution (victim-host observations vs. sample evidence)

On the infected PC the user observed several malicious processes at once:
conhost.exe, svchost.exe, forfiles.exe, modified DLLs, and the 4 dropped
files copied to %TEMP% and re-executed.

Evidence from the sample itself (38 MB image dump + 32 MB heap dump + all
decoded config plaintexts + full 90-slot hard IAT): **zero** occurrences of
`forfiles`, `conhost`, `svchost`, `dllhost`, `cmd.exe`, `--headless`,
`.bat`, `powershell`, `mshta`, `rundll32`, `schtasks` or any `%TEMP%` path.
The hard IAT is pure Rust/MSVC runtime support (no CreateProcess, no
WriteProcessMemory, no networking). This DLL's own capability chain ends at:
side-load -> hook libvlc_new -> anti-VM gates -> AES-GCM config decrypt ->
stealer main -> bootstrap API resolution (LoadLibraryA hidden by hash) ->
C2 contact.

Therefore the proxy-execution choreography seen on the host belongs to the
**downloaded stage**, not to this DLL. That choreography matches the current
(2025-2026) loader toolkit documented by Malwarebytes, Microsoft DEX and
Acronis for delivering Amatera / Lumma / Vidar-family stealers:

- **forfiles.exe proxy execution** (T1202):
  `forfiles.exe /p %TEMP%\<random dir> /m <file> /c "cmd /c ren @file X.bat
  && call X.bat"` — used to launch a dropped batch payload from a random
  TEMP directory; also strips Mark-of-the-Web in these chains.
- **conhost.exe headless relaunch** (T1218):
  `"C:\\WINDOWS\\System32\\conhost.exe" --headless cmd.exe /c ...` — runs
  the next stage with no visible console window.
- **svchost.exe injection** (T1055): the stealer is hollowed/APC-injected
  into a trusted system process so credential theft runs under a legit
  binary (this kit's earlier generation used the same technique class in
  dllhost.exe).
- **Modified DLLs on disk**: side-load proxy DLLs (like the trojanized
  libvlc.dll analyzed here) plus stealer staging files next to them.
- **TEMP relocation + re-run**: standard staging — copy the 4 files to a
  fresh random TEMP directory and re-execute so the payload survives
  deletion of the original and escapes the install directory.

Multiple malicious processes at once is expected for this chain: the loader
batch relaunches itself headless, forfiles runs the payload batch, and the
final stealer lives inside an injected svchost — three visible processes
from one drop.

## Protection chain (why sandboxes fail)
1. CPU-bomb decryptor ~500k insns per 32B block
2. PEB host check: main module must be genuine vlc.exe (name table vlc.exe/VLC.EXE)
3. NtQuery* / TLS anti-debug, firmware-table + registry VM checks (config-driven, see above)
4. Hash-gated self-wiping buffers
5. Two-layer config obfuscation (GCM + 91-chunk hash gate + per-byte transform)

## blobs/
- aes_calls.json: per-call key/nonce/tag/ciphertext captured in emulation
- blob_*_GCM_plain.bin: authenticated GCM plaintexts
- config_before.bin: blob A plaintext (pre-transform)
- config_after.bin: blob A after the per-byte second-layer transform
- config_P.bin: 32-byte param block P used by the transform

## emu/
- emu21.py/emu22.py, patch21.py/patch22.py: trigger emulation, AES + fragment capture
- emu24.py/patch24.py: adds gate-A bypass, transform-loop instrumentation,
  pre/post config dumps, deserializer tracing
- emu30.py: full natural 2-pass libvlc_new-hook run (config phase + stealer
  main 0x1006961a); outputs stealer_main_exec_trace.txt, emu30_apilog.txt
- iat_map.json: all 94 hard IAT slots resolved to dll!function
- decode_stealer_strings.py: offline getter mini-emulator (magic → .rdata
  source pointer) for the fragment-decode call sites
- transform_offline.py: verified offline reimplementation of 0x100834da/0x10083447
- decode_static_all2.py: static decoder for the 135 fragment sites (ror+keytab)
- chunk_attack.py: brute-force fragment matcher over the 91 config chunks
- scan_tags.py: classifies all 56 custom-resolver call sites (mode 0/1/2)
- crack_hash.py: recovered hash function (init 0xf38e2509, poly 0xde31b805)
  + brute-force: K=0xd1ada724 → LoadLibraryA
- apinames.txt: ~1,300-name Windows API dictionary used for the brute-force
- task_a_state.md: Task A (emu37 gate-force) state snapshot — post-gate
  fragment chain findings ("VirtualProtect" assembly), custom export
  resolver analysis, fake-export RVA fix, LoadLibraryW handler gap, and
  the emu37 rebuild checklist (including common-process environment
  simulation).
