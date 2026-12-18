# FACTS — consolidated, anchor-checked claims

Consolidation audit output (see `CONSOLIDATION_STATUS.md`). Only claims with a
locatable committed anchor (JSON/hex/trace + offset or hash) appear under
**Confirmed facts**, with grade (S-grade static / E-grade emulator-observed) and
anchor path. `[F]` primed/synthetic values are never confirmed IOCs.
Incident-account-only claims appear only under **Reported-not-verified**.
Retracted/superseded claims appear only under **Disproven / retracted**.
Unresolved items appear under **Open questions**. Ledger IDs (`CLM-…`) refer to
`analysis/emu/claim_ledger.json`.

Batch 1 (README.md preamble + §§1–4, units U0001–U0005) contains no E-grade
claims: no emulator-observed statement was confirmed in this batch, so no
trace-file citation in this file is outstanding from Batch 1.

Batch 2 (user-directed: `analysis/emu/browser_theft_findings.md` preamble +
§§0–4, units U0149–U0154, processed out of priority order) likewise contains
no E-grade confirmed claims. Its confirmed entries are string-presence
facts anchored in `analysis/emu/payload_strings_expanded.txt` call-site
rows; reading/copying/decryption actions behind those strings remain open
unless a later unit anchors them.

## Confirmed facts


### S1 — Stage 1 (Ren'Py dropper)

- **S1-00 — Evidence boundary for Stage 1.** Aside from the committed listing
  `analysis/samples/renpy_loader/script_rpyc.py`, the raw Stage 1 artifacts
  (`libwin.rpa`, the `.ega` dotfile, the encrypted Stage 2 archive, and beacon
  traffic) are not part of the committed binary set. Grade `[S]`.
  Anchor: baseline tracked-file inventory in `CONSOLIDATION_STATUS.md`
  (Phase 0). Ledger: CLM-0035, CLM-0404.
- No S1 capability (config decode, anti-VM, beacon, unpack, MotW strip,
  detached launch, HMAC gate) is confirmed in Batch 1: every Stage 1
  capability claim in §§1–2 is incident-account / listing tier and is listed
  under **Reported-not-verified** below.

### L — Loader (VLC side-loading)

- **L-01 — Bundle file identities, sizes, hashes, and image bases.** The
  bundle consists of: `w83THiByz.exe` (genuine VLC 3.0.21 `vlc.exe`,
  969,608 B, SHA-256 `4cc729b554326ccc62205d46b95353dcb34cadf095b904e941814e902e0925b2`);
  `libvlcdatutosi.dll` (genuine `libvlc.dll`, 185,224 B, SHA-256
  `4fe0bcff85410fc17a37dd6d17a6557427c10991ee4f9014e1ccec7c1542a10c`);
  `libvlccore.dll` (2,680,200 B, SHA-256
  `d55b519477ff7be1be5b1b7c6870d6313e3e3bebb7c9ece0ece5992322a33107`); and the
  loader `libvlc.dll` (3,031,040 B, SHA-256
  `5073d174752669b60a5b01d5653ab2736eaf1a66776d399c74448399ac5fa7af`).
  Image bases: `0x10000000` (loader), `0x400000` (host/payload),
  `0x6a500000` (`libvlcdatutosi.dll`), and `0x6a740000` (`libvlccore.dll`).
  The four bundle files are committed only as plain-text hex dumps under
  `analysis/samples/drop_bytes/`. Signed/unsigned status is **not** part of
  this entry (see Open questions).
  Grade `[S]`. Anchors: `analysis/emu/capability_negative_scan.json`
  (`artifacts[]` bytes/sha256/image_base per file), `analysis/hashes.txt`,
  `analysis/emu/export_diff.json` (`trojan_base`), `analysis/emu/pe_parse.json`
  (`optional_header.image_base`, `genuine_base`). Ledger: CLM-0004, CLM-0009,
  CLM-0037, CLM-0039, CLM-0040, CLM-0041, CLM-0147, CLM-0149, CLM-0586.
- **L-02 — Export forwarding.** The loader has 317 exports in total: 314 are
  forwarded to `libvlcdatutosi.dll`, and 3 are non-forwarded —
  `DllMain` (RVA `0x5422d`), `libvlc_audio_output_device_list_release`
  (RVA `0xa4e10`), and `libvlc_new` (RVA `0x1090`). Grade `[S]`.
  Anchor: `analysis/emu/export_diff.json` (`trojan_export_count`,
  `non_forwarder_exports`, `ordinal_base`, `trojan_non_forwarded_ordinals`).
  Ledger: CLM-0011, CLM-0042. (The looser prose phrasing is under
  Disproven / retracted.) The genuine `libvlc.dll` has 316 exports
  (`genuine_export_count` in the same file; CLM-0150), and the named
  forwarder example `libvlc_add_intf` at RVA `0x2da24d` forwards to
  `libvlcdatutosi.libvlc_add_intf` (`ordinal_1` in the same file; CLM-0154).
  Ordinal nuance: `rundll32 <dll>,#1` reaches that forwarded genuine
  export, not the malware trigger (`ordinal_1.note` in the same file;
  CLM-0408).
  Structural diff to the genuine file: official `libvlc.dll` is 185,224 B
  with 12 sections and 316 exports; the trojan is 3,031,040 B with
  5 sections, all 316 genuine exports preserved plus added `DllMain`
  (CLM-0363).
- **L-05 — Entry / trigger address chain.** PE entry `0x100965a0`
  (`DllMainCRTStartup_12` -> `fcn.10096430`) leads to trigger wrapper
  `0x100542ee`, guarded by the once-latch at `0x102e2178`. Grade `[S]`.
  Anchors: `analysis/emu/census.json` (`entry_note` and function VA records),
  `analysis/emu/file_map.json` (trigger/latch records at `0x100542ee`).
  Ledger: CLM-0012, CLM-0343 (1885-line block trace anchoring stealer-main
  execution extent, `analysis/emu/stealer_main_exec_trace.txt`).
- **L-08 — Activation gates in the final emulated run (disclosed forcing).**
  In `step3_emu37_evidence_run2.txt` there are zero `[GATE-FORCE]` /
  `[GATE2-FORCE]` markers (gates 1/2/3 passed without forcing), while the
  run did use disclosed harness forcing: `[GATE-A` ×2 (match-path forcing,
  5,300 B plaintext injection), `[RESOLVE-FIX]` ×6 (forced resolver stubs),
  `[CHECK-FORCE]` ×2 at `0x403398de`, and one `[PARITY-PATCH]` (not ecx ->
  neg ecx, no state forcing). Gate instruction semantics themselves await
  the deployment-sequence unit. Grade `[E]`.
  Anchor: `analysis/emu/step3_emu37_evidence_run2.txt` (lines 103, 658,
  993–1111, 2244, 2542, 2577; zero-counts counted at adjudication).
  Ledger: CLM-0161.
- **L-09 — Fragment layer.** Offline enumeration decoded 537 of 602 getter
  sites (65 residual sites fail on nested pointer arguments). The fragment
  base `0x10258208` is the base of the gap fragment-source region, not a
  config container: single static `lea` reference at `0x1005a742`,
  `static == live` byte-identity across consumed regions, and no network
  IOC in the fragment layer (as recorded in the JSON). Grade `[S]`.
  Anchor: `analysis/emu/gap_iocs.json` (`fragment_layer.coverage`,
  `c2.closed_hypothesis`/`disproof`). Ledger: CLM-0164, CLM-0165, CLM-0743.
- **L-11 — Heaven's Gate door (payload-side record).** `gap_iocs.json`
  records a Heaven's Gate transition (`push 0x33` / `retf`) with a
  `WOW32Reserved` (`TEB32+0xC0`) fetch returning door `0x7FFE0300`, routed
  by `ssn_of(name) = (len(name)*7 + 0x11) & 0xff`. Grade `[S]`.
  Anchor: `analysis/emu/gap_iocs.json` (`syscall_door`). Ledger: CLM-0168.
- **L-14 — AES-256-GCM config envelope (blob A).** Algorithm AES-256-GCM,
  call site `0x10080d20`, full key
  `d94a2ad215e42d7562c0b62faca8aae0025abd71887a0dd8630a15180cc66a68`;
  blob A ciphertext length is 5,300 bytes; GCM tag verification passes for
  all four blobs in the envelope. Envelope layout is
  `nonce(12) || tag(16) || ciphertext` with latch byte `0x102e17c4` and
  runtime key buffers at `0x102e17a0`/`0x102e17b0`; the four blob lengths
  are 5,300 / 84 / 458 / 380 bytes. Blob A plaintext equals
  `config_before.bin`; `config_after.bin` is a different 5,300-byte file
  (re-encryption state as recorded in the JSON note). The deserializer entry at `0x10081ee5`
  consuming the authenticated plaintext is anchored in `work_items.json`
  source-stream/parse-loop records. Grade `[S]`.
  Anchors: `analysis/blobs/aes_key_verified.json`, `analysis/emu/work_items.json`.
  Ledger: CLM-0017, CLM-0045, CLM-0169, CLM-0171, CLM-0172, CLM-0373, CLM-0587.
- **L-16 — Deserializer templates.** The authenticated config plaintext is
  consumed by the custom deserializer (entry `0x10081ee5`) into
  pointer-bearing work-item templates: live descriptor fields are
  payload-heap pointers, pool base `0x100aa4c0`, two worker thunks
  (`0x1001efcf`/`0x1001efd4`), and two opaque dwords, with no
  length-prefixed string/URL/host/key field in the descriptor layer.
  A clean run enumerates 2 such items. The source object fields are
  `+0x00` capacity, `+0x04` data pointer, `+0x08` length, `+0x0c` secondary
  pointer (blob A @ `0x401c0460` len 5300; blob C @
  `0x401c7ad0`/`0x401c8390` len 458; blob B @ `0x401c8ff0` len 84), and the
  parse-loop address ranges are recorded in `work_items.json`
  (`0x1008220a`…`0x1008233d`). A clean single run executes 8 deserializer
  calls (per-call sizes summing to 352 B) yielding 2 POST structs and
  2 worker hits. Grade `[S]` (run counts also trace-anchored, `[E]`).
  Anchors: `analysis/emu/work_items.json` (`record_layout.descriptor`,
  `record_layout.source_object`, `record_layout.parse_loop_addresses`,
  `source_streams`, `items`, `premise_check`, `reconciliation`),
  `analysis/emu/step3_emu37_evidence_run2.txt`,
  `analysis/blobs/aes_key_verified.json` (envelope feeding it).
  Ledger: CLM-0139, CLM-0173, CLM-0174, CLM-0176.
- **L-17 — Pool assembly.** 48 chunks totaling `0xaca00` bytes are assembled
  at base VA `0x100ae888`. Grade `[S]`.
  Anchor: `analysis/emu/pool_manifest.json` (`base_va`, `expected_total`,
  `chunks[]`, `gates.chunk_total_0xaca00`). Ledger: CLM-0014.
- **L-18 — Decoded payload output.** The assembled pool decodes (pipeline in
  `pool_manifest.json`) to a 707,072-byte PE32 with SHA-256
  `df9a5f17615a39dedfc4d596f7ac18e5ee100c94d71d8391e1e20c9ed9204992`.
  Entropy drops 7.9997 (assembled) -> 6.1028 (decoded) with MZ/PE gates
  passing. Pipeline parameters: byte transform
  `out[i] = ror8((raw[i] + 0x60) * 0xf3, 5)`; rolling-hash gate words
  `0x93b5f134`/`0x67af4957`; keystream PRNG words
  `0x65132393 0x6eca096b 0x6f936943 0xd28f49bc 0x8367dc5b 0x2f88e121`;
  three-round transforms `(cl,ebx)` = `(6,0xf8790903)`, `(4,0x504f37e9)`,
  `(3,0x9a1b1beb)`. Grade `[S]`. Anchors: `analysis/emu/pool_manifest.json`
  (`sha256_decoded`, `gates`, `entropy`, `pipeline`, `decoded_pe_header`),
  `analysis/emu/pe_parse.json` (`size`, `sha256`).
  Ledger: CLM-0015, CLM-0180, CLM-0181, CLM-0327.
- **L-19 — Anti-replacement binding.** The stage-3 hash gate covers the pool
  plus the genuine `libvlcdatutosi.dll` PE descriptors (captured verdict
  words `hashA=0x93b5f134`, `hashB=0x67af4957`), and the stage-4 keystream
  PRNG reuses those words — an anti-replacement binding as recorded in the
  manifest. Grade `[S]`. Anchor: `analysis/emu/pool_manifest.json`
  (`pipeline.stage3_hash_gate`, `pipeline.stage4_keystream_prng`).
  Ledger: CLM-0052.
- **L-20 — Manual mapping into the host (qualified address).** Committed data
  records the PE32 payload manual-mapped into the `vlc.exe` host, with the
  payload identified as `RtkAudioService.exe` (see L-22). The mapping address
  is run/heap-dependent and must not be read as a single invariant VA:
  `0x4032e160` is recorded for the emu38 path, and `0x40330fe0` appears as a
  runtime origin in `file_map.json`. Grade `[S]`.
  Recorded loader injection primitives are `VirtualAlloc`,
  `VirtualProtect`, `LoadLibraryA`, `GetProcAddress`, `GetModuleHandleW`,
  and `NtAllocateVirtualMemory`. Grade `[S]`.
  Anchors: `analysis/emu/gap_iocs.json` (`location_next`,
  `injection_primitives`), `analysis/emu/file_map.json` (runtime origin
  records), `analysis/emu/body_iocs.json` (`process_name`).
  Ledger: CLM-0016, CLM-0178.
- **L-21 — Payload header wiping and decoy entry point.** In `pe_parse.json`:
  `time_date_stamp = 0`, `rich_header.present = false`, and the Export,
  Import, Debug, TLS, and IAT data directories are each absent
  (RVA/size 0). `AddressOfEntryPoint = 0xce4e261d` while
  `size_of_image = 0xd7000`, i.e. the entry RVA is far outside the image.
  The body is a PE32 EXE (not a DLL), i386, image base `0x400000`, 5
  sections (`.text` @ `0x401000`, `.rdata` @ `0x46f000`, `.data` @
  `0x48f000`, `.rsrc` @ `0x4d0000`, `.reloc` @ `0x4d1000` in file_map
  absolute-VA form), with `DYNAMIC_BASE`+`NX_COMPAT` characteristics.
  Grade `[S]`. Anchors: `analysis/emu/pe_parse.json`
  (`coff_header`, `rich_header`, `data_directories`, `optional_header`),
  `analysis/emu/payload_iocs.json` (`image.entry`). Ledger: CLM-0055, CLM-0056, CLM-0328, CLM-0601.
- **L-22 — Payload masquerade identity and decoy strings.** The payload
  `.rsrc` identity is `RtkAudioService.exe` / `Realtek HD Audio Manager`,
  FileVersion and ProductVersion `10.0.22631.4993`, and its `.data` contains
  decoy audio-service log strings (`Initializing audio subsystem...`,
  `Default device: Speakers (Realtek)`, `Sample rate: 48000 Hz`). Grade `[S]`.
  Anchors: `analysis/emu/body_iocs.json` (`process_name` offsets `0xa7044`,
  `0xa7120`, `.rsrc`, utf16le), `analysis/emu/body_strings.txt` (`.rsrc`
  identity/version lines; `.data` log lines at `0x8e01c`, `0x8e07d`,
  `0x8e0a0`). Ledger: CLM-0054.
- **L-24 — Loader section table and file-size boundary.** Loader sections
  are `.text` @ `0x10001000` (vsize `0xa5a3f`, raw `0xa5c00`), `.rdata` @
  `0x100a7000` (vsize `0x23930f`, raw `0x239400`), `.data` @ `0x102e1000`
  (vsize `0x18dc`, raw `0x1200`), `.rsrc` @ `0x102e3000` (vsize `0x3a4`,
  raw `0x400`), `.reloc` @ `0x102e4000` (vsize `0x3498`, raw `0x3600`);
  the last raw end equals the file size `0x2e4000` (no overlay beyond it
  in those records). The hard-IAT map at `0x100a7000` contains 91 slots
  (90 named: 87 kernel32, 2 ntdll, 1 libvlcdatutosi; first slot null in
  the map) and no networking DLL keys — the source heading's "94 slots"
  figure is not the map count. Scoped zero-checks: that IAT map contains
  no CreateProcess/WriteProcessMemory entries, and the decoded config
  heap text contains zero proxy-execution term hits (counted; inventories
  only, not the full dumps named in the source). The committed
  `vlc_stealer.yar` contains rules carrying the resolver hash constants
  (init/poly/K/magic as recorded in the file; four rules in the file).
  Other data-directory claims
  (security/export/import/debug) are not part of this entry. Grade `[S]`.
  Anchors: `analysis/emu/file_map.json` (`images.loader.sections`,
  `images.loader.size`), `analysis/emu/census.json`
  (`images.loader.sections`), `analysis/emu/iat_map.json` (91 slots).
  Ledger: CLM-0260, CLM-0346, CLM-0358, CLM-0359, CLM-0366, CLM-0562.

- **L-25 — Automated function census counts.** `census.json` contains
  4,978 loader functions (17 explained, 2 thunks, 4,959 unexplained; 560
  with non-empty sensitive-reference lists) and 5,387 payload functions
  (1 explained, 220 thunks, 5,166 unexplained). `UNEXPLAINED` is an
  annotation-coverage label, not a malicious verdict. Grade `[S]`.
  Anchor: `analysis/emu/census.json` (`images.loader.functions`,
  `images.payload.functions`, counted at adjudication).
  Ledger: CLM-0268, CLM-0270, CLM-0271, CLM-0592, CLM-0740, CLM-0741.

### P — Payload (in-memory stealer)

- **P-05 — PowerShell template strings present (string presence only).**
  Decoded strings include the `-Command` base64/`[scriptblock]::Create`
  template, the `-File` template, ` /qn /norestart`, `/d /s /c "`, and
  `\Sysnative\WindowsPowerShell\v1.0\powershell.exe`, with provenance in
  `payload_iocs.json`. Launcher execution action is not part of this
  entry. Grade `[S]`.
  Anchor: `analysis/emu/payload_iocs.json` (`powershell`).
  Ledger: CLM-0236.
- **P-01 — In-process payload execution (scoped).** The PE32 payload is
  manual-mapped into the `vlc.exe` host (L-20), its PE IAT/imports are
  wiped (L-21), and its native calls go through `0x451xxx` Hell's Gate
  wrappers (P-41 identities). Live-host execution beyond the manual-map
  record is not part of this entry. Grade `[S]`.
  Ledger: CLM-0428.
- **P-02 — Native slot identities (resolved subset).** `native_slots.json`
  records 11 resolved slots, including `0x4cf008=CreateProcessW`,
  `0x4cf00c=WideCharToMultiByte`, `0x4cf010=MultiByteToWideChar`,
  `0x4cf014=GetOEMCP`, `0x4cf018=CreatePipe`,
  `0x4cf01c=SetHandleInformation`, `0x4cf020=WriteFile`,
  `0x4cf030=CreateThread`, `0x4cf034=GetTickCount`,
  `0x4cf038=GetExitCodeProcess`, `0x4cf03c=GetEnvironmentVariableA`
  (each with struct VA/seed/count/dword0; method validation recorded in
  the same file). Remaining slots stay unknown. Grade `[S]`.
  Anchor: `analysis/emu/native_slots.json` (`slots`, `validation`).
  Ledger: CLM-0293, CLM-0867, CLM-0868, CLM-0869.
- **P-04 — Launcher dispatcher modes.** `tasking_map.json` records
  dispatcher `0x4209a0` modes by first character: `'1'` process executor
  `0x420f90`, `'2'` conhost/`--headless` path, `'3'` rundll32 lazy string,
  `'4'` PowerShell builder `0x46c307`, `'5'` unhandled (no switch case),
  `'6'` msiexec lazy string. `--headless` inventories contain no
  Chrome/Edge launcher strings (zero hits counted in the decoded
  inventories). Trigger/data-source for modes remains open (see below).
  Grade `[S]`. Anchors: `analysis/emu/tasking_map.json`
  (`launcher_0x4209a0`), `analysis/emu/payload_strings_expanded.txt`.
  Ledger: CLM-0291, CLM-0292, CLM-0795. Exact handler addresses/first actions per
  mode are in the same `tasking_map` record (CLM-0671).
- **P-06 — Task executor tail (partial record).** `tasking_map.json`
  records the `0x421fde` common-tail entry sources, name-format/path-join
  actions, first-byte `'2'`/`'4'` compares, and `.exe`/`.ps1` extension
  caches at `0x4c4918..0x4c4928`; the first-byte route table itself is
  recorded UNKNOWN there. Grade `[S]` (partial).
  Anchor: `analysis/emu/tasking_map.json` (`executor_0x421fde`,
  `client_state_machine.q3_executor_compares`).
  Ledger: CLM-0672, CLM-0679.
- **P-09 — Environment marker string present.** `C:\Zooec4` occurs in the
  decoded payload heap dump at `0x401c2d90`, with `ZOOEC4` rows at
  `0x401c2f20`/`0x401c30b0`. Probe behaviour is not part of
  this entry. Grade `[S]`. Anchor: `analysis/config_decoded_heap.txt`
  (lines 44, 66, 88). Ledger: CLM-0187, CLM-0747.
- **P-10 — Module-name strings present.** Decoded/module-list records
  contain the module names listed in `gap_iocs.json` `api_module_list`
  (advapi32, user32, shell32, wininet, ws2_32, wintrust, crypt32, shlwapi,
  version, gdi32, ole32, oleaut32, winmm, userenv, netapi32, iphlpapi,
  dnsapi, psapi, dbghelp, secur32, mpr, shcore) plus kernel32/ntdll/
  libvlc-family names in the watchlist contexts. Case-variant probing
  action is not part of this entry. Grade `[S]`.
  Anchor: `analysis/emu/gap_iocs.json` (`api_module_list`).
  Ledger: CLM-0437, CLM-0752.
- **P-11 — Decoy PRNG state (recorded verdict).** `gap_iocs.json` records
  a 128-bit PRNG state at `0x403c0860` runtime-seeded once with
  `9c8c1aec 6dac5a12 95633f2a 490f676c`, never advancing (writers
  parity-gated), no self-patch observed in that run, no VEH registered,
  and `int 0x29` sites as real fast-fails. Checker count/termination
  specifics are not part of this entry. Grade `[S]`.
  Anchors: `analysis/emu/gap_iocs.json` (`parity_selfpatch_verdict`,
  `c2.location_next`), `analysis/emu/step3_emu37_evidence_run2.txt`
  line 2577. Ledger: CLM-0188.
- **P-12 — Machine-identity strings present.** Decoded strings/paths
  include the `Cryptography`, `CentralProcessor\0`, and `CurrentVersion`
  registry paths, the zero-GUID template, `Domain`, `MachineGuid`, and
  environment prefixes `TEMP=`/`USERNAME=`/`USERPROFILE=`. Identity-read
  action is not part of this entry. Grade `[S]`.
  Anchors: `analysis/emu/payload_iocs.json` (`registry_paths`, `guids`,
  `environment_variables`), `analysis/emu/payload_strings_expanded.txt`
  (`Domain`, `MachineGuid`, `USERPROFILE=` rows). Ledger: CLM-0197, CLM-0765, CLM-0787.
- **P-13 — Version string present; no second PE module in the carve
  record.** `4.6.7-alpha1` occurs at three expanded-inventory sites
  (`0x436baa`, `0x456d8e`, `0x45778d`). The nested-carve record contains
  exactly one valid PE (offset 0, the main PE32) among MZ candidates and
  an empty `high_entropy_runs` list — scoped support for "no 64-bit
  module found in `pool_decoded.bin`" under that methodology; residence
  in an inner layer or absence from this build remains open. Grade `[S]`.
  Anchors: `analysis/emu/payload_strings_expanded.txt`,
  `analysis/emu/nested_carve/carve_report.json`,
  `analysis/emu/pe_parse.json`. Ledger: CLM-0239, CLM-0240, CLM-0241,
  CLM-0244, CLM-0833. Telemetry field tokens (`hi`, `lu`, `WORKGROUP`, and the
  version string) also occur as expanded-inventory rows; serializer
  action/field semantics are not part of this entry (CLM-0440).
- **P-14 — Chromium store/profile/extension strings present (string
  presence only).** Decoded payload strings include `\Login Data` (plus
  `\Login Data For Account` and `-wal` variants), `\Web Data`, `\History`,
  `\Cookies` and `\Network\Cookies`, `\Local State`, `localstate.key`,
  `encrypted_key`, `LOCK`, and `-wal`/`-shm`/`-journal` sidecars; Chromium
  profile directory names `Default`, `Profile 1`…`Profile 18`,
  `Guest Profile`, `System Profile` in the `0x416c00–0x417d00` cluster; and
  extension-data strings `\IndexedDB\chrome-extension_`,
  `_0.indexeddb.leveldb`, `\Local Storage\leveldb\`,
  `\Sync Extension Settings\`, `\SyncExtSettings`, and `\Ext\`. This entry
  confirms the strings' presence at the recorded call sites; it does not by
  itself confirm the theft/decryption action. Grade `[S]`.
  Anchor: `analysis/emu/payload_strings_expanded.txt` call-site rows
  (e.g. `\Local State` @ `0x410f65`, `\Login Data` @ `0x42565f`,
  `\Login Data For Account` @ `0x4256de`, `\History` @ `0x4257e6`,
  `\Cookies` @ `0x4255e0`, `\Network\Cookies` @ `0x425dbb`,
  `localstate.key` @ `0x410f28`, `encrypted_key` @ `0x410ff6`, profile rows
  `Default` @ `0x416d11` … `Profile 18` @ `0x4171c4`,
  `\IndexedDB\chrome-extension_` @ `0x417941`). Ledger: CLM-0060, CLM-0089,
  CLM-0093, CLM-0095, CLM-0096, CLM-0098, CLM-0099, CLM-0100, CLM-0101,
  CLM-0102, CLM-0103, CLM-0104, CLM-0105, CLM-0106, CLM-0107.
- **P-15 — Firefox artifact strings present (string presence only).**
  Decoded payload strings include `\Profiles`, `profiles.ini`,
  `prefs.js`/`\prefs.js`, `logins.json` (and `\logins.json`), `key4.db`,
  `key3.db`, `cert9.db`, `cookies.sqlite`, `places.sqlite`,
  `formhistory.sqlite` (each with leading-slash variants where recorded),
  `-wal`/`-shm` sidecars, `\storage\default`, and the fragments
  `\moz-extension+++`, `^userContextId=4294967295\idb`, `\idb`. The `extensions.webextensions.uuids`
  pref-name claim and the prefs-parser/enumeration action are **not** part
  of this entry (see Open questions). Grade `[S]`.
  Anchor: `analysis/emu/payload_strings_expanded.txt` call-site rows
  (e.g. `\Profiles` @ `0x409291`, `profiles.ini` @ `0x430a52`,
  `\prefs.js` @ `0x41c6ba`, `logins.json` @ `0x43080e`,
  `\key4.db` @ `0x409ac6`, `\key3.db` @ `0x409f31`,
  `\cookies.sqlite` @ `0x4099cc`, `\moz-extension+++` @ `0x41cd7f`) and
  `analysis/emu/payload_iocs.json` (`browser_artifacts` for
  `\storage\default`).
  Ledger: CLM-0071, CLM-0075, CLM-0078–CLM-0088, CLM-0200.
- **P-16 — Cursor path/token strings present (string presence only).**
  The full Cursor `state.vscdb` path and the `accessToken` string are
  present in the decoded layers. SQLite token-extraction action is not
  part of this entry. Grade `[S]`.
  Anchors: `analysis/emu/payload_iocs.json` (`browser_artifacts`),
  `analysis/emu/payload_strings_expanded.txt` (`accessToken` @ `0x469849`).
  Ledger: CLM-0201, CLM-0831.
- **P-17 — Steam strings present (string presence only).** Decoded payload
  strings include `Valve\`, `Steam`, `InstallPath`, `users`, `AccountName`,
  `Connect`, `Cache`, `\config\`, `loginusers.vdf`, `local.vdf`, and
  `\AppData\Local\Steam\`, plus the staging fragment `o/41/tokens.txt` at
  `0x44ca73`. Registry-read/file-collection action is not part of this
  entry. Grade `[S]`.
  Anchor: `analysis/emu/payload_strings_expanded.txt` call-site rows
  (`Valve\` @ `0x44bcbf`, `InstallPath` @ `0x44bdbc`,
  `loginusers.vdf` @ `0x44c8df`, `\AppData\Local\Steam\` @ `0x44c9a1`,
  `o/41/tokens.txt` @ `0x44ca73`). Ledger: CLM-0108, CLM-0109.
- **P-19 — Seed/password staging names present (string presence only).**
  Decoded strings include `g/extension/seeds_unverified` @ `0x41620d` and
  `g/extension/passwords` @ `0x416283`. Their bucket semantics are not
  confirmed here (see Open questions). Grade `[S]`.
  Anchor: `analysis/emu/payload_strings_expanded.txt` rows at those call
  sites. Ledger: CLM-0110, CLM-0111.
- **P-20 — File-collection extension tokens present (direction unknown).**
  The 34 tokens (30 bare extensions plus `.lnk`, `.exe`, `.ps1`, `*.exe`)
  are present as decoded strings; inclusion-vs-exclusion direction per
  token is explicitly unknown in the source and is not confirmed here.
  (A later grabber analysis asserts a 99-token exclude array applied by
  the walker — held UNVERIFIED in the ledger, CLM-0835.)
  Grade `[S]`. Anchor: `analysis/emu/payload_iocs.json`
  (`file_extensions`, `other`). Ledger: CLM-0202.
- **P-21 — UNC/NT prefix strings present.** `\??\UNC\` and `\??\` prefix
  strings are present in the decoded layer. Shortcut-resolution action is
  not part of this entry. Grade `[S]`.
  Anchor: `analysis/emu/payload_iocs.json` (`paths`). Ledger: CLM-0203.
- **P-22 — Screenshot staging names present (string presence only).**
  Decoded strings include `g/screen/screen.bmp` @ `0x414857` and
  `g/screen/screen.jpg` @ `0x415377`. Capture API/action is not part of
  this entry. Grade `[S]`.
  Anchor: `analysis/emu/payload_strings_expanded.txt` rows at those call
  sites. Ledger: CLM-0112, CLM-0113.
- **P-28 — Staging filenames present (string presence only).** Decoded
  strings include `tokens.txt` @ `0x469a76` and `\uuid.txt` @ `0x41d397`.
  ZIP-builder/feeding action is not part of this entry. Grade `[S]`.
  Anchor: `analysis/emu/payload_strings_expanded.txt` rows at those call
  sites. Ledger: CLM-0114, CLM-0115.
- **P-23 — Registry path strings present; no write-capable registry API
  evidenced.** Path strings include Tcpip\Parameters and App Paths
  (native + WOW64) rows plus the P-12 paths. Write-capable registry names
  are inventory-only in the negative scan (P-42 basis). Actual read calls
  are not confirmed by this entry. Grade `[S]`.
  Anchors: `analysis/emu/payload_strings_expanded.txt` (Tcpip/App Paths
  rows), `analysis/emu/capability_negative_scan.json` (`claims.persistence`).
  Ledger: CLM-0450, CLM-0553.
- **P-24 — Captured per-run session-key values (volatile).** The emu38
  captured values `[0x4ca924]=0x2d323b43`, `[0x4ca928]=0xedd2a101`,
  `[0x4ca92c]=0x00000001`, `[0x4ca930]=0x1b04dc66` are recorded as expected
  constants in committed code, with the seed source `[0x7ffe0330]`
  (emu38 default 1). These are per-run volatile values, not invariant
  keys/IOCs. The key-schedule function semantics are not part of this
  entry. Grade `[S]`.
  Anchor: `analysis/emu/payload_config_decrypt.py` (lines 9–10, 25, 291).
  Ledger: CLM-0184.
- **P-29 — Thread/AFD records.** `native_slots.json` contains resolved
  `RtlCreateUserThread` API records, and the capture records contain an
  `NtCreateFile` record for path `\Device\Afd\Endpoint` at caller
  `0x43b133`. (Worker-spawn claims via other thread APIs in §31 are
  **not** confirmed here — see Open questions.) Grade `[S]`.
  Anchors: `analysis/emu/native_slots.json` (`slots`),
  `analysis/emu/c2_request_capture.json` (`records`).
  Ledger: CLM-0290, CLM-0306, CLM-0874. Scoped absence: the loader IAT map's DLL
  keys are kernel32/ntdll/libvlc only and the payload IAT is wiped
  (L-24/L-21 records) — no ws2_32/WinINet/WinHTTP import keys there
  (CLM-0501).
- **P-32 — DoH request mechanism and resolver endpoints (captured,
  fictions disclosed).** The committed capture records a genuine-form DoH
  `POST /dns-query` request (175 B in §36's table) with
  `application/dns-message` accept/content type, and AFD_CONNECT records
  for the four resolver IP literals (`8.8.8.8`, `8.8.4.4`, `1.1.1.1`,
  `1.0.0.1`) with the two DNS host names; a decoder record also contains
  resolver IP literals. Capture `fictions_active` (primed globals,
  injected DNS answer, synthetic server flight, seeded port/context) are
  disclosed in the capture files themselves — mechanism only, domain
  values are primed (P-33). Grade `[E]` (mechanism) / `[S]` (records).
  Anchors: `analysis/emu/c2_request_capture.json`,
  `analysis/emu/resolver_literal_decoder.json`. Ledger: CLM-0308, CLM-0311, CLM-0611, CLM-0615, CLM-0617.
- **P-33 — C2 check-in request format (mechanism only; Host primed).**
  The forced capture records a 64-byte `GET / HTTP/1.1` request shape
  with a Host header and `Connection: close`. The Host **value** in the
  captures is primed input (`PRIME_DOMAIN` in both capture configs; a
  control capture with a different primed value moves the Host), so no
  domain from that capture is a confirmed endpoint here — see
  Reported-not-verified for the primed-tier domain strings. Grade `[E]`
  (format), `[F]` (Host value, never an IOC).
  Anchors: `analysis/emu/c2_request_capture_forced.json`,
  `analysis/emu/c2_request_capture_control.json`. Ledger: CLM-0309,
  CLM-0310, CLM-0894 (15 priming-map records: 12 endpoint + 3 version globals). Neither capture (DoH POST nor this GET) contains a
  User-Agent string (zero hits counted in both capture files; CLM-0504).
- **P-35 — Response extractor is wipe-only (probe-scoped).** In the
  committed p3 probe, the `0x434338` scanner extracts the delimited
  region, base64 decoding is recorded, and the decoded-buffer readers /
  dispatcher calls / exec calls lists are empty, with no session-key
  reads recorded on that path. Grade `[E]` (probe-scoped, fictions
  disclosed in the probe config).
  Anchor: `analysis/emu/p3_command_dispatch.json`
  (`variants[].probe`). Ledger: CLM-0312, CLM-0319. Format-probe records
  (`p2_format_probe.json`, 6 variants) likewise record stored bodies with
  no session-key reads and no dispatcher entry, and a framed-probe run
  whose 44-char base64 region decoded to 32 recorded bytes before the
  wipe path (CLM-0645, CLM-0649, CLM-0650, CLM-0652;
  `analysis/emu/p2_tasking_capture.json` stored-body record for the
  marker run; Phase-3 five-variant probe and the seeded-ZIP Channel-B
  experiment record (`p4_channelb_dispatch.json`: ring state captured,
  zero ZIP/finalize/sink/launcher calls in that slice) likewise support
  the wipe-only/early-exit scope (CLM-0653, CLM-0655, CLM-0661;
  short-blob channel record CLM-0673 in `tasking_map.json`).
- **P-36 — Inbound dispatcher static map.** Dispatcher `0x40d800` switches
  on a call-site mode byte (recorded callers pass only 0 or 2; modes 1 and
  3–8 statically unreachable in that record), mode 0 reads once-cache
  `[0x4ab31c]` and enters VM `0x40f4bd` whose handler table is encoded and
  whose second table is runtime-populated (operand encoding unknown in
  the same record). Grade `[S]`.
  Anchor: `analysis/emu/tasking_map.json` (`dispatcher_0x40d800`,
  `vm_0x40f4bd`). Ledger: CLM-0317. Mode targets, per-mode once-caches,
  struct provenance (six caller args, mode byte written once), gate
  semantics records, and client caller lists are likewise recorded in
  the same file (`modes`, `mode_once_caches`, `gates`,
  `client_state_machine`); the static verdict recorded there is that
  inbound tasking is not server-driven in this build (no response-derived
  input reaches the executor in the static analysis). Ledger (Batch 28
  additions): CLM-0669, CLM-0670, CLM-0674, CLM-0675, CLM-0677, CLM-0682.
- **P-41 — `0x451xxx` wrapper identities (9 resolved, 2 unresolved).**
  Resolved: `0x451228 NtQuerySystemTime`, `0x451259 NtDelayExecution`,
  `0x45134d NtResumeThread`, `0x45136a NtSetEvent`,
  `0x451401 NtWaitForSingleObject`, `0x451630 NtCreateEvent`,
  `0x45175a NtReadFile`, `0x4517a9 NtCreateFile`,
  `0x4517dc NtCreateThreadEx` (with tabled ret imm16 values);
  `0x451210` and `0x451772` unresolved (range-assigned per `ssn_map`
  conclusion). 49 of 56 SSN slots named in that record. Grade `[S]`.
  Anchors: `analysis/emu/wrapper_identities.json`,
  `analysis/emu/ssn_map.json` (`cleanup_audit`, `status`, `conclusion`).
  Ledger: CLM-0303, CLM-0888.
- **P-34 — SSPI DLL strings present.** Decoded strings include
  `sspicli.dll`, `bcryptprimitives.dll`, and `advapi32.dll` with the
  blob/call/seed provenance recorded in `payload_iocs.json`. (`secur32.dll`
  was not located in the inventories adjudicated here.) Grade `[S]`.
  Anchor: `analysis/emu/payload_iocs.json` (`dlls`). Ledger: CLM-0194, CLM-0610, CLM-0872, CLM-0875, CLM-0876, CLM-0877, CLM-0896.
  `native_slots.json` also records `InitializeSecurityContextA` at struct
  `0x470700` (and `0x4706f0` struct records); TLS handshake/record action
  is not part of this entry (CLM-0461).
- **P-37 — HTTP vocabulary strings present.** Decoded strings include
  `http`, `https`, `POST`, `chunked`, `Transfer-Encoding`, `Content-Length`,
  `Host`, `close`, and `Domain` with blob/call/seed provenance. Upload
  framing/action is not part of this entry. Grade `[S]`.
  Anchors: `analysis/emu/payload_iocs.json` (`http`,
  `url_scheme_fragments`), `analysis/emu/payload_strings_expanded.txt`
  (`Domain` row). Ledger: CLM-0193, CLM-0784.
- **P-42 — Persistence: confirmed none in scanned artifacts.** The
  negative scan's persistence claim records no decoded/image hits, with
  write-capable autostart API names inventory-only (no evidenced call
  site) and no Run/RunOnce/Winlogon/AppInit/Startup/service/task/
  WMI-consumer strings decoded; verdict in that record is
  "Confirmed none in artifacts" (scoped to loader/payload/blob-A
  separation in the same file). Grade `[S]`.
  Anchor: `analysis/emu/capability_negative_scan.json`
  (`claims.persistence`). Ledger: CLM-0385.
- **P-38 — Static C2 seed and URL limit.** `llm.irongatepfs.cc` is decoded at
  call site `0x448f43` from blob VA `0x489c00` (helper `0x418060`, seed
  `0xec6bdaf7`) and stored at `[0x4ca958]`; it is the only independently
  decoded domain confirmed in this batch. No full URL was recovered in the
  decoded-string inventory (`urls` is empty; no concatenation site proven),
  and that inventory likewise records no campaign ID
  (`explicit_campaign_id` is null) and no IP/target-list fields.
  Grade `[S]`. Anchor: `analysis/emu/payload_iocs.json` (`iocs.domains[]`,
  `iocs.urls`, `campaign_assessment.note`). Ledger: CLM-0019, CLM-0064, CLM-0143.
- **P-39 — XOR-decoded strings present.** `xor 0x5a` and `xor 0x4d` decoded
  strings are present in the payload string layer (table organization not
  separately adjudicated). Grade `[S]`. Anchor: `analysis/emu/body_strings.txt`
  (`X` lines, e.g. offset `0x7d7a9`). Ledger: CLM-0059.
- **P-40 — Decoded-string inventory expansion.** The earlier decoded layer
  (`payload_iocs.json`, seven helpers) covered 153 decoded strings; the
  expanded inventory in `payload_strings_expanded.txt` contains 361
  call-site rows. Grade `[S]`. Anchors:
  `analysis/emu/payload_iocs.json` (`summary.decoded`, `helper_schemes`),
  `analysis/emu/payload_strings_expanded.txt` (361 non-comment rows),
  `analysis/emu/capability_negative_scan.json` (`decoded_string_count`).
  Ledger: CLM-0067, CLM-0069.

## Reported-not-verified

Incident-account-only and listing-tier claims. These are **not** confirmed
facts; they are recorded here so they are not silently promoted. Ledger tier
`reported-not-verified` unless noted.

- Stage 1 (Ren'Py) capabilities from the listing: dotfile config decode
  (Base64 + rolling-XOR key named in the account), BIOS anti-sandbox check,
  MAC telemetry HTTP GET beacon (domain named in the account), in-memory
  unpack to `%TEMP%\tmp-<5 digits>-<12 chars>\`, `:Zone.Identifier`
  Mark-of-the-Web strip (`ZoneId=0`), detached `forfiles.exe` launch, and the
  HMAC time-slot password gate for `.bat`/`.cmd` payloads. (CLM-0008,
  CLM-0027–CLM-0034.)
- Lure/container identities named only in the account: the ~900 MB FM 27.1.1
  ZIP lure and the Stage-2 bundle ZIP name (CLM-0001, CLM-0002, CLM-0023).
- Suspected family attribution ("ACR / Amatera + MawaStealer cluster",
  medium confidence, family name unconfirmed in the source quote)
  (CLM-0003). See also Open questions.
- Injection into `svchost.exe` or `explorer.exe` as reported by the incident
  account (CLM-0047, CLM-0119), the Windows BAM execution-artifact claim
  (CLM-0118), and the Windows Defender detection name reported by
  the incident account (CLM-0048). None is derived from committed
  artifacts in these batches.
- Second-dropper screenshot chain (RenPy/Amatera reconstruction from
  user-provided screenshots + external reporting, incl. its BAT/EtherHiding
  narrative and domain list in the source) and the victim-host process
  observations (incl. the svchost injection/hollowing toolkit claim):
  reported-not-verified tier throughout (CLM-0355–CLM-0357, CLM-0365,
  CLM-0368–CLM-0371). No screenshot-chain domain is a confirmed IOC here.
- API-inventory limit: the candidate API-name inventory contains 1,285
  names of which only 94 are located in structured evidence (1,191
  inventory-only) — inventory presence alone is not capability evidence
  (CLM-0389; `analysis/emu/apiname_map.json` totals).
- Primed/carried-forward domain strings `audit.zenlinkrtu.cc` and
  `typekit.net`: they occur as expanded-inventory rows, but per the later
  provenance review they are **not** independently decoded domains and are
  never confirmed IOCs here — `llm.irongatepfs.cc` (P-38) is the only
  independently decoded domain. (CLM-0141, CLM-0142.)
- Host-status judgement that the host is "treated as unrecoverable" and
  requires a full wipe (CLM-0025), and the account statement that no
  hardcoded URL/IP is present and C2 is resolved at runtime (CLM-0062);
  the accompanying "2,332-candidate count is from the account" attribution
  (CLM-0058).
- Authorship/method statements used only as provenance: the Part I
  incident-account convention (CLM-0007) and the "zero execution"
  methodology line (CLM-0005, grade `[U]`, not tier-tagged as an IOC claim).

## Disproven / retracted

- **Export-count phrasing "317 exports forwarding to
  `libvlcdatutosi.dll`".** Superseded: 317 is the total export count;
  314 forward and 3 are the named non-forwarders (see L-02). Ledger:
  CLM-0043 (SUPERSEDED, `superseded_by` CLM-0042). Anchor:
  `analysis/emu/export_diff.json`.
- **Chromium profile upper bound "Profile 1…Profile 20".** Superseded:
  the committed expanded-string rows stop at `Profile 18` @ `0x4171c4`
  (no `Profile 19`/`Profile 20` rows), and the same source file's later
  correction states `Profile 1`–`Profile 18` (see P-14). Ledger: CLM-0090
  (SUPERSEDED, `superseded_by` CLM-0089). Anchors:
  `analysis/emu/payload_strings_expanded.txt`,
  `analysis/emu/browser_theft_findings.md` lines 606–608.
- **Single-run "24 work items" (24 × 0xC0 descriptors from one run).**
  RETRACTED: the 2,880 B dump underlying the figure was append-mode
  (`open(..., 'ab')`, never truncated), so it cannot be attributed to one
  stream; a clean run yields 8 deserializer calls / 2 POST structs /
  2 worker hits (see L-16). Ledger: CLM-0177 (RETRACTED, `superseded_by`
  CLM-0176). Anchors: `analysis/emu/work_items.json`
  (`reconciliation.append_semantics`, `reconciliation.verdict`,
  `premise_check`), `analysis/emu/step3_emu37_evidence_run2.txt`.
- **"`MachineGuid` itself is absent from the string layer".** SUPERSEDED:
  the expanded 361-string inventory contains a `MachineGuid` row
  @ `0x40fa40` (see P-12). Ledger: CLM-0198 (SUPERSEDED, `superseded_by`
  CLM-0197). Anchor: `analysis/emu/payload_strings_expanded.txt`.
- **"Root cause of the historical 2,880-byte dump is unknown" (§17).**
  SUPERSEDED (narrowed): the recorded append-mode mechanism replaces the
  blanket unknown (see the retracted single-run figure above); only the
  exact historical composition remains open. Ledger: CLM-0223
  (SUPERSEDED, `superseded_by` CLM-0177).
- **Loader sensitive-reference count "556".** SUPERSEDED: counting
  `census.json` loader records with non-empty `sensitive[]` at
  adjudication gives 560 (see L-25). Ledger: CLM-0269 (SUPERSEDED,
  `superseded_by` CLM-0268).
- **"Strings are assembled lazily inside the work-item workers"**
  (config_crypto §5 claim as characterized in §33). RETRACTED by the §33
  correction: worker bodies are recorded as custom big-integer kernels
  with no byte stores / fragment-base references (dedicated revisit unit
  to come). Ledger: CLM-0298 (RETRACTED, `superseded_by` CLM-0297).
- **Blanket "`0x4cf000` slot/API names unknown" (§23/§34 lists).**
  SUPERSEDED in part: 11 slot identities are resolved in
  `native_slots.json` (see P-02); only remaining slots stay unknown.
  Ledger: CLM-0294 (SUPERSEDED, `superseded_by` CLM-0293).
- **DllMain-detach "activation edge" as an activation mechanism.**
  RETRACTED by the same-section correction (recorded there as benign Rust
  stdlib TLS cleanup). Ledger: CLM-0344 (RETRACTED, `superseded_by`
  CLM-0342). Anchor: `analysis/REPORT.md` stealer-main correction NOTE.
- **"`vlc_stealer.yar` contains two rules" (REPORT detection section).**
  SUPERSEDED: the committed file contains four rules (counted; see L-24).
  Ledger: CLM-0359 (SUPERSEDED, `superseded_by` CLM-0358).
- **Assumed stealer features not evidenced in this variant** (negative
  scan): clipboard theft, keylogging, webcam/audio capture, dedicated
  Discord/Telegram token theft, UAC bypass, reverse shell, ransomware,
  LSASS/SAM dumping, and process hollowing (including the notepad.exe
  hollowing hypothesis, recorded in the scan basis as clean-file sampling
  with no mapping/stub-write/execution). Generic extension-storage
  collection may capture wallet/Discord data opportunistically per the
  same scan basis. Ledger: CLM-0386, CLM-0904. Anchor:
  `analysis/emu/capability_negative_scan.json` (`claims.*` verdicts).
- **MALWARE_BEHAVIOR_REPORT "forwards 317 exports" phrasing (§3).**
  SUPERSEDED: 317 total / 314 forwarded (see L-02). Ledger: CLM-0542
  (SUPERSEDED, `superseded_by` CLM-0042).
- **Payload entry point "0xce8e261d" (MALWARE §4.1).** SUPERSEDED:
  committed JSON states `0xce4e261d` (see L-21). Ledger: CLM-0551, CLM-0602 (FILE_MAP instance)
  (SUPERSEDED, `superseded_by` CLM-0056).
- **File-map "every 1 KiB page" (ANALYSIS_MAP preamble).** SUPERSEDED:
  committed `file_map.json` pages are 4,096-byte pages (loader 740 pages
  counted). Ledger: CLM-0567 (SUPERSEDED; winning data in
  `analysis/emu/file_map.json` page records).
- **ANALYSIS_MAP gloss "c2 capture harness report (no real plaintext
  captured)".** SUPERSEDED in scope: committed captures contain recorded
  request-plaintext records (DoH/GET mechanisms, P-32/P-33) with
  primed/synthetic fictions disclosed — the gloss survives only as
  "no unprimed/genuine capture". Ledger: CLM-0591 (SUPERSEDED,
  `superseded_by` CLM-0308).
- **P1_STATUS retracted-hypotheses appendix (original readings):**
  Host-literal-cache fault source; AFD CONNECT/BIND sites
  `0x43a909`/`0x43a8e2`; runaway fill loop at `0x463ae9`; "0x43b46e must
  be forced"; Criterion-2 ill-posed (any peer synthetic); key-struct tail
  dword as name length; worker deadlock/never-returns; Attr 4 as
  SECPKG_ATTR_SIZES truncated; EncryptMessage/DecryptMessage never
  reached; `0x4517dc`=NtDeviceIoControlFile / `0x45136a`=send identities;
  AFD record I/O at `0x40ae10`/`0x40ae54`; config AES key changes with
  KUSER_SHARED_DATA; `0x416c00` cluster as Firefox enumerator.
  Ledger: CLM-0625–CLM-0637 (RETRACTED; corrected identities/sites stand
  at P-41/P-32/P-14 as noted per entry).
- **Capability-inventory count "48 entries" (SESSION_LOG extraction
  bullet).** SUPERSEDED: committed `capability_inventory.json` counts 49
  entries (41/5/2/1; the log's later bullet itself notes the earlier "48"
  predates the confirmed-none entry). Ledger: CLM-0712 (SUPERSEDED,
  `superseded_by` CLM-0375).
- **"Exact slot names blocked" (TODO P1.1) and synthetic-EAT prototype
  no-match outcome (TODO runtime sprint).** SUPERSEDED for the 11 resolved
  slots by the snapshot-replay oracle identities in `native_slots.json`
  (see P-02); remaining slots stay open. Ledger: CLM-0718, CLM-0738
  (SUPERSEDED, `superseded_by` CLM-0293).
- **`LOCK` as a named mutex.** Disproven as scoped: `payload_iocs.json`
  records `LOCK` as the Chrome profile lock filename (with `\Local\` a
  namespace prefix) and no complete named mutex decoded. Ledger:
  CLM-0767. Anchor: `analysis/emu/payload_iocs.json`
  (`campaign_assessment.mutex_note`).
- No other claim was marked RETRACTED in Batches 1–33. Retraction chains
  whose source units are later in the todo queue are recorded when those
  units are processed; they are not anticipated here.

## Open questions

- Live C2 endpoint (full URL/port/path and any live contact): unknown in
  this batch; only the static seed in P-38 is confirmed, with no full URL
  recovered (CLM-0065, grade `[U]`).
- Family name attribution beyond the account's medium-confidence cluster
  label (CLM-0003).
- Signed/unsigned status of the genuine VLC files and of the loader proxy:
  no signature-structure anchor located in Batches 1–3 (CLM-0010, CLM-0038,
  CLM-0152) — likewise the §9 overlay/certificate/icon coordinates
  (CLM-0155, CLM-0156), the bundle-table MD5s (CLM-0148), and the genuine
  files' EP RVAs (CLM-0151), all prose-only so far.
- Resolver semantics and gate instruction semantics (addresses seen only
  in annotation labels so far) (CLM-0013, CLM-0159, CLM-0160, CLM-0166);
  `.rdata`-unlock trace specifics (CLM-0163); anti-VM-matrix role of the
  5,300-byte blob (CLM-0046); AES-NI block identification at
  `0x100843cd` (CLM-0170); SSN-stub validation shape (CLM-0167);
  custom worker-hash byte-exact claim (CLM-0185); anti-VM suite beyond
  the P-09 marker string (CLM-0186); session-key schedule function
  (CLM-0183); pool span value (CLM-0162); XOR-table contents beyond
  P-39 presence (CLM-0182).
- Action-level harvesting behind the confirmed strings (reading/copying/
  decrypting Chromium/Firefox stores, Steam registry/file collection,
  screenshot capture, staging feeders): Batch 2 confirms string presence
  only (P-14, P-15, P-17, P-19, P-22, P-28); the actions await their
  collector/cluster units. Likewise chunked HTTPS POST framing / per-run
  keys (CLM-0018, CLM-0020).
- Firefox `extensions.webextensions.uuids` pref-name claim and the
  prefs.js parser / `moz-extension` enumeration flow: no expanded-inventory
  row anchors the pref name in Batch 2 (CLM-0073, CLM-0074, CLM-0076);
  awaits the Firefox-collector unit of the same file.
- Staging-bucket semantics for `seeds_unverified` vs `passwords`
  (CLM-0116) and the full App-Bound marker conjunction (CLM-0061; a later
  same-file consumer hunt at lines 692–706 reports no static consumer —
  that unit is processed later and is not anticipated as a fact here).
- Exact invariant manual-map address: heap/run-dependent by the committed
  records (L-20); a single VA must not be cited without its run context.
- Whether the `MachineGuid` **value** (beyond its parent key path, both
  strings present per P-12) is actually read (CLM-0224); whether a 64-bit
  browser module resides in an inner per-run-keyed layer or is absent
  from this build (CLM-0244 scope note).
- `0x3f` tag meaning, remaining unnamed `0x4cf000` slots (11 resolved,
  P-02), VM record grammar / executor route table (P-36 unknowns), and
  inbound task deserialization (§23/§34/§37 lists; later units claim
  partial resolutions — processed in their own batches)
  (CLM-0258, CLM-0302, CLM-0320).
- §31 upload-ring/thread specifics (NtSetEvent consumer, one-shot worker
  spawn via NtCreateThreadEx, IOCTL send) and raw-AFD construction:
  flagged against later same-file corrections (thread-creation search);
  do not cite §31 for worker spawning (CLM-0289, CLM-0290 scope).
- Loader data directories (security/export/import/debug/IAT/TLS RVAs and
  the unsigned conclusion) and the 64 KB entropy-window range (CLM-0261,
  CLM-0262) — prose-only so far, no loader directory JSON located.
- Loader integrity gates / second transform layer / nested sub-blobs
  (CLM-0336–CLM-0338), hash-resolver mode semantics and single-match
  brute-force claim (CLM-0354), getter design generalization (CLM-0352),
  and the loader-stage token-sweep interpretation — the sweep's zero-list
  is scoped to the outer-loader emu30 stage, **not** the payload body
  (CLM-0350) — await their dedicated units/artifacts.
- §25 sweep negatives (XOR/magic/UTF-16/slack, CLM-0263–CLM-0267),
  BIP39 wordlist/assembly/validation and staging-trio gating semantics
  (CLM-0276–CLM-0279) — await their dedicated units.
- **CONFLICT CLM-0573 (+ second instance CLM-0582):** `ANALYSIS_MAP` C2 table asserts an
  `NtCreateThreadEx` worker spawn at `0x43b1a6–0x43b3xx` (status M; cf.
  README §35 correction CLM-0305), while the later browser-theft
  thread-creation search (unit not yet processed) reports no
  11-argument `NtCreateThreadEx`-shaped direct call site with a payload
  StartRoutine. Wrapper identity `0x4517dc=NtCreateThreadEx` itself is
  confirmed (P-41); the specific spawn call/arguments are in conflict —
  see CONFLICT queue in `CONSOLIDATION_STATUS.md`. Do not cite either
  side for worker spawning until the thread units adjudicate.
- Detection proposals are untested/open: the four §15.1 YARA candidates
  (CLM-0211–CLM-0214) and the three §15.2 behavioral detection ideas
  (CLM-0215–CLM-0217), whose constituent behaviours are partly unverified
  above. Family attribution likewise remains assessed-not-proven
  (CLM-0218).
