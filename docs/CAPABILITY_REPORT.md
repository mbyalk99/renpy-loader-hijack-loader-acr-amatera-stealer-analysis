# CAPABILITY REPORT — FM 27 Repack → Trojanized VLC → Rust Stealer

| Field | Value |
| :--- | :--- |
| **Report date** | 2026-12-15 |
| **Scope** | Full capability synthesis for the FM 27.1.1 Ren'Py lure, the trojanized VLC 3.0.21 bundle, and the embedded 32-bit Rust stealer |
| **Method** | Static PE/disassembly analysis, offline Unicorn emulation, cryptographic reconstruction, string-layer decoding; no sample execution as a process and no live network |
| **Primary sources** | `README.md` Parts I–V, `MALWARE_BEHAVIOR_REPORT.md`, `DEFENSE.md`, `analysis/REPORT.md`, `analysis/emu/*` |
| **Capability catalogue** | `analysis/emu/capability_inventory.json` — 49-entry baseline: **42 confirmed, 4 partial, 2 unknown, 1 confirmed-none**; separate **15-entry `not_evidenced` register** in the same JSON (not counted in the 49) |
| **Evidence grades** | `[S]` static artifact, `[E]` emulator-observed, `[F]` disclosed fiction / synthetic or primed input, `[U]` unknown |

> **Handling warning.** This repository contains live-malware-derived artifacts. Nothing in this report was obtained by running the sample as a process. Dynamic observations come from Unicorn emulation with all network and process I/O black-holed or synthetic. The live binaries remain uncommitted and are restored locally with `analysis/emu/restore_local_inputs.py`.

---

## 1. Bottom line

The bundle is a **three-stage infostealer chain**, not a single-purpose loader:

1. **Stage 1 — Ren'Py dropper.** A repacked Ren'Py game (`Setup.exe` + malicious `script.rpyc` in `libwin.rpa`) decodes a hidden config, performs BIOS-based anti-VM checks, beacons the host MAC address, unpacks a VLC bundle into a randomized `%TEMP%` directory, strips Mark-of-the-Web, and launches it detached through `forfiles.exe`.
2. **Stage 2 — VLC side-loading loader.** A signed `vlc.exe` loads an **unsigned** `libvlc.dll` proxy. The proxy forwards 314 legitimate `libvlc_*` exports to a renamed genuine `libvlcdatutosi.dll`, runs a once-only DllMain trigger, resolves APIs through a custom resolver and Heaven's Gate direct syscalls, unlocks its own `.rdata`, decrypts an AES-256-GCM configuration, and manual-maps a 707,072-byte PE32 stealer into `vlc.exe`.
3. **Stage 3 — In-memory Rust stealer.** The payload masquerades as `RtkAudioService.exe`, harvests Chromium/Firefox stores, Cursor/VS Code tokens, Steam data, BIP39 seed phrases, arbitrary files and screenshots, packages them in an in-memory ZIP, and exfiltrates over raw AFD sockets using DoH resolution and Schannel TLS.

**Most important capability conclusions:**

- **Credential and session theft is the core purpose.** Browser login databases, cookies, Web Data, Firefox key databases, Cursor access tokens and crypto-wallet seed phrases are explicit targets.
- **The loader is built for stealth and anti-replacement.** Export forwarding, environment gating, a lazy string layer, direct syscalls, `.rdata` self-modification, an authenticated config envelope, and payload decryption bound to the genuine DLL descriptors all protect the chain.
- **C2 is HTTPS-capable and DoH-resolved.** The mechanism is confirmed, including a captured DoH request and C2 check-in; the live endpoint/port is not recovered.
- **Inbound tasking is not proven.** The dispatcher and launchers exist, but the response path observed in emulation is a wipe-only extractor; the server-task source and VM record grammar remain unknown.
- **No persistence is evidenced.** No Run keys, services, scheduled tasks, WMI consumers, COM hijacks, or startup-folder writes exist in the malware-derived artifacts.
- **Several commonly assumed stealer features are absent or only generic in this variant:** clipboard theft, keylogging, webcam/audio capture, dedicated Discord/Telegram token theft, UAC bypass, reverse shell, ransomware, LSASS/SAM dumping, and process hollowing. Generic Chromium extension-storage collection can still capture wallet/Discord data opportunistically; see §8.

---

## 2. Evidence model and limits

### 2.1 Grades used in this report

| Grade | Meaning |
| :--- | :--- |
| `[S]` | Present in a static artifact: PE structure, disassembly, decoded string, config, or file map. |
| `[E]` | Observed in the offline Unicorn emulator: memory state, API-boundary trace, captured request/response, or byte-exact gate match. |
| `[F]` | Disclosed fiction: synthetic C2 server data, primed domains, or other harness-supplied values. Never treat as a real IOC. |
| `[U]` | Not established by the available evidence. |

### 2.2 What “confirmed” means here

`capability_inventory.json` uses **confirmed** for capabilities stated as verified in `README.md`/artifacts, **partial** where the mechanism is mapped but a detail or trigger is unresolved, and **unknown** where the README explicitly lists an open question. A capability can be **present in code** without having been observed on a victim host; this report describes the artifact’s capability surface, not a live incident timeline.

### 2.3 Important limits

- **No process execution.** The sample was never run as a process. All dynamic evidence is Unicorn emulation.
- **No live network.** C2 request/response evidence is synthetic. Captured domains marked `[F]` are primed inputs, not confirmed infrastructure.
- **Payload runtime is blocked dynamically.** The payload’s parity-gated decoy maze fires before runtime tables are initialized (all runtime slots zero in the c2sim7 heap dump). The manual map at `0x4032e160` and the executor/tasking path are therefore documented statically / from the full-chain analysis, not observed end-to-end in that emulator run.
- **Payload base is heap-layout dependent.** The calibrated runtime base is `0x40330fe0` (delta `0x3FF30FE0` from link base `0x400000`); `EB_PAYLOAD_BASE` can override it after allocation changes.
- **API inventory is not proof.** `apinames.txt` contains 1,285 candidate names; only **94** are located in structured evidence (`iat_map`, decoded fragments, payload strings, native slots, syscall wrappers). The other **1,191** are inventory-only. Registry-write names in particular exist only in generic API corpora.
- **Stage 1 is a supplied listing.** `analysis/samples/renpy_loader/script_rpyc.py` is a plain-text listing from the incident account, never executed and not cross-checked against the raw `libwin.rpa`/`.ega` artifacts (which are not in the repository).

---

## 3. Kill chain at a glance

```text
[Stage 0]  FM 27.1.1 lure ZIP (~900 MB, incident account)
              │
              ▼
[Stage 1]  Repacked Ren'Py Setup.exe
              ├─ hidden dotfile → Base64 → rolling XOR → JSON config
              ├─ BIOS anti-VM check
              ├─ MAC telemetry beacon
              ├─ in-memory VLC bundle unpack → %TEMP%\tmp-<5>-<12>\
              ├─ :Zone.Identifier = ZoneId=0
              └─ forfiles.exe detached launch
              │
              ▼
[Stage 2]  Signed vlc.exe + unsigned libvlc.dll proxy
              ├─ 317 exports; 314 forwarded to libvlcdatutosi.dll
              ├─ DllMain trigger 0x100542ee / once-latch 0x102e2178
              ├─ environment + activation gates
              ├─ lazy fragments, custom resolver, Heaven's Gate
              ├─ .rdata PAGE_READONLY → PAGE_READWRITE
              ├─ AES-256-GCM config → varint/type-stream → 0xC0 work items
              ├─ 48-chunk pool → 5-stage decode → 707,072-byte PE32
              └─ manual map into vlc.exe at 0x4032e160
              │
              ▼
[Stage 3]  Rust stealer (disguised as RtkAudioService.exe)
              ├─ anti-VM / anti-debug / decoy maze
              ├─ browser, token, seed, file and screenshot collection
              ├─ in-memory ZIP staging
              ├─ DoH → TLS → C2 GET / (primed domain in capture)
              ├─ Channel-B ZIP upload ring
              └─ command launchers: cmd/conhost/rundll32/PowerShell/msiexec
```

---

## 4. Stage 1 — Ren'Py dropper `[S]`

Source: `analysis/samples/renpy_loader/script_rpyc.py` (309-line listing), `README.md` §2, `MALWARE_BEHAVIOR_REPORT.md` §2. This stage is documented from the supplied listing, not from a binary in the repository.

| ID | Capability | Mechanism / artifact | Evidence |
| :--- | :--- | :--- | :--- |
| **S1-01** | Hidden-config decode | Finds the first dotfile in the game directory (`glob(".*")[0]`), Base64-decodes it, then rolling-XORs with `81034149cd6f48c8821340204f92766e` to recover JSON (`file_nm`, `pasw`, `exc_fl`, `snd_bx`, `pb_s`, `hash`, `tg_s`, `ct_s`). | `[S]` listing |
| **S1-02** | Anti-VM / anti-sandbox | Reads `HKLM\HARDWARE\DESCRIPTION\System\BIOS` values `SystemManufacturer` and `SystemProductName`; compares against obfuscated hypervisor tokens and exits silently when a match is found. A `snd_bx` config flag and an `ignore.txt` marker bypass the check. | `[S]` listing |
| **S1-03** | Host telemetry beacon | Builds an HTTP `GET` to `emac-node10.inapi.click` with the MAC-derived node ID (`uuid.getnode()`), plus obfuscated `pub`/`hashid`/`tid`/`ctid` query parameters; sent from a daemon thread. | `[S]` listing; domain not found in binary artifacts |
| **S1-04** | In-memory bundle unpack | Decrypts the Stage 2 archive in memory (`io.BytesIO`), reads ZIP entries, and writes them to `%TEMP%\tmp-<5 digits>-<12 alphanumeric>\`; creates subdirectories as needed. | `[S]` listing |
| **S1-05** | MotW bypass | Writes a `:Zone.Identifier` alternate data stream containing `[ZoneTransfer]\r\nZoneId=0\r\n` to each dropped file, stripping the Mark-of-the-Web warning. | `[S]` listing |
| **S1-06** | Filename / extension randomization | If the archive contains an `.exe` and DLLs, DLLs are written with random 2–3 character extensions and renamed back after a 2-second delay. `.lnk` executables are likewise renamed to a random extension. | `[S]` listing |
| **S1-07** | Script polymorphism | For `.bat`/`.cmd`-only archives, inserts a random `REM <uuid>` line near the end of the script and renames the file to a random extension before execution. | `[S]` listing |
| **S1-08** | Multi-format execution | Branches on the payload extension: `.exe` → detached launch; `.lnk` → rename then launch; `.bat`/`.cmd` → `cmd /c ren @file <name>.bat & call <name>.bat`; `.msi` → `msiexec /i`; `.ps1` → `powershell.exe -ExecutionPolicy Bypass -File`; otherwise direct execution. | `[S]` listing |
| **S1-09** | Detached process launch | Uses `forfiles.exe /p <dir> /m <file> /c "cmd /c call @path"` with `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP` (`0x8 | 0x200`) to sever the parent-child process tree; hidden `STARTUPINFO` for the non-forfiles branches. | `[S]` listing |
| **S1-10** | Time-slot password gate | For `.bat`/`.cmd` payloads containing `%1`, computes an HMAC-SHA256 password over a 86,400-second time slot with key `A9ebcUzAJ3_5t17npEwVEqkU4_0eRRuCe1FwW1095fQ`, valid for a 90-day horizon; passes the first 20 hex characters to the script. | `[S]` listing |

**Stage 1 boundary.** The raw `libwin.rpa`, `.ega`, encrypted Stage 2 archive and beacon traffic are not committed. The listing proves the dropper’s logic, not that a particular host executed every branch. Three capabilities above (S1-06–S1-08) are extracted directly from the listing and are not separately enumerated in the 49-entry inventory; the inventory’s seven Stage 1 entries cover the core config, anti-VM, beacon, unpack, MotW, detached-launch and HMAC-gate behaviors.

---

## 5. Stage 2 — VLC side-loading loader

Source: `README.md` §§9–10, `MALWARE_BEHAVIOR_REPORT.md` §3, `analysis/emu/deployment_sequence.md`, `loader_string_map.md`, `config_crypto.md`, `work_items.md`, `pool_manifest.json`, `export_diff.json`.

### 5.1 Delivery, disguise and export forwarding

| ID | Capability | Mechanism / artifact | Evidence |
| :--- | :--- | :--- | :--- |
| **L-01** | DLL side-loading | A genuine signed VLC 3.0.21 `vlc.exe` (`w83THiByz.exe`, SHA-256 `4cc729b5…925b2`) loads an unsigned `libvlc.dll` (3,031,040 B, SHA-256 `5073d174…fa7af`) from the application directory instead of the real 185 KB library. | `[S]` `README.md` §9; `export_diff.json` |
| **L-02** | Export-forwarding proxy | The proxy has **317 exports**: **314** forward to `libvlcdatutosi.dll` (the renamed genuine `libvlc.dll`, SHA-256 `4fe0bcff…2a10c`); 3 are non-forwarded: `DllMain` (ordinal 317, RVA `0x5422d`), `libvlc_audio_output_device_list_release` (ordinal 26, RVA `0xa4e10`), and `libvlc_new` (ordinal 220, RVA `0x1090`). | `[S]` export directory RVA `0x2d95a0`, size `0x6498`; `export_diff.json` |
| **L-03** | Genuine-looking metadata | Embeds a valid VLC 3.0.21 `.rsrc` (`VideoLAN`, `VLC media player`, `3,0,21,0`, VideoLAN copyright) and has no overlay; the loader itself is unsigned (security directory `0/0`). | `[S]` `README.md` §§9, 24 |
| **L-04** | Ordinal-trigger nuance | `rundll32 <dll>,#1` reaches the forwarded genuine `libvlc_add_intf` export, **not** the malware trigger; the proxy is reached through normal VLC loading of `libvlc_new`. | `[S]` `export_diff.json` |

### 5.2 Trigger, latch and gates

| ID | Capability | Mechanism / artifact | Evidence |
| :--- | :--- | :--- | :--- |
| **L-05** | DllMain trigger | PE entry point RVA `0x965a0` (`VA 0x100965a0`, `DllMainCRTStartup_12`) checks `fdwReason == 1` (`DLL_PROCESS_ATTACH`) and hands off to `fcn.10096430`; trigger wrapper `0x100542ee`. | `[S]` `README.md` §10.1 |
| **L-06** | Once-only execution | Once-latch at `0x102e2178` ensures the trigger runs at most once per process. | `[S]` |
| **L-07** | Environment gate | `0x10015e4a` plus host-context checks: host must be `vlc.exe`; current directory and username strings are assembled from fragments; drop shape is validated before activation. | `[S]` `deployment_sequence.md` §1 |
| **L-08** | Activation / resolution gates | Gate 1 `0x1005a735` (`cmp [esp+0x68], 0; je skip`) selects activation; Gate 2 `0x1005a979` checks the `VirtualProtect` resolution slot; Gate 3 `0x1005abe0` checks the `LoadLibraryA` resolution slot. | `[S]`; gate 1 abort observed in emulation `[E]` |

### 5.3 String layer, resolver and direct syscalls

| ID | Capability | Mechanism / artifact | Evidence |
| :--- | :--- | :--- | :--- |
| **L-09** | Lazy fragment strings | Encoded fragments live in the gap region `0x10258208–0x102e0400`; **537 of 602** getter sites were decoded offline (~336 lazy string getters). No C2 endpoint lives in this layer (0 IOC hits across 24 TLDs, URL/IP/mutex sweeps). | `[S]` `loader_string_map.md` |
| **L-10** | Custom export resolver | Resolver `0x10088bcd` walks module export tables with its own name hashing; used instead of the Windows loader for sensitive APIs. | `[S]` `README.md` §10.4 |
| **L-11** | Heaven's Gate direct syscalls | Switches to 64-bit code with `push 0x33; retf`; reads the syscall door through `fs:[0xC0]` → `0x7FFE0300`; routes by SSN `(len(name)*7 + 0x11) & 0xff`; harvests Nt exports from real ntdll. | `[S]`; ntdll export walk and `TEB64+0xC0` transition observed `[E]` |
| **L-12** | SSN-stub integrity check | `0x100163f2` validates the `B8 <ssn> … BA … FF D2 C2/C3` shape of ntdll stubs before using them, detecting inline hooks. | `[S]` `activity_inventory.md` §6 |
| **L-13** | `.rdata` self-modification | `NtProtectVirtualMemory` flips its own `.rdata` at `+0xa7000` from `PAGE_READONLY` to `PAGE_READWRITE` so the loader can patch/consume its data. | `[S]`; `VirtualProtect` role observed `[E]` |

### 5.4 AES-256-GCM configuration envelope and deserializer

| ID | Capability | Mechanism / artifact | Evidence |
| :--- | :--- | :--- | :--- |
| **L-14** | Authenticated config envelope | AES-256-GCM at `0x10080d20`; runtime key `d94a2ad215e42d7562c0b62faca8aae0025abd71887a0dd8630a15180cc66a68`; four blobs of 5,300 / 84 / 458 / 380 bytes; tags verified; AES-NI key expansion at `0x100843cd–0x10084420`. | `[S]`/`[E]` `config_crypto.md` |
| **L-15** | Config re-encryption | After consumption, the config is re-encrypted with a fresh nonce/tag, reducing plaintext lifetime in memory. | `[S]` `config_crypto.md` §5 |
| **L-16** | Custom deserializer | Varint/type-stream parser at `0x10081ee5` produces `0xC0`-byte work-item templates; a clean run yields **2** work items (2 POST structs / 2 worker hits), not 24 (earlier append-mode count corrected). The `0x3f` tag meaning remains unknown. | `[S]` `work_items.md` |

### 5.5 Payload pool and anti-replacement binding

| ID | Capability | Mechanism / artifact | Evidence |
| :--- | :--- | :--- | :--- |
| **L-17** | Chunked payload assembly | 48 chunks totaling `0xaca00` bytes at `0x100ae888` in `.rdata`; no separate encrypted container outside this pool. | `[S]` `pool_manifest.json` |
| **L-18** | Multi-stage pool decode | Decode pipeline: byte transform `out[i] = ror8((raw[i] + 0x60) * 0xf3, 5)`; rolling-hash gate (`0x93b5f134` / `0x67af4957`); keystream PRNG (`0x65132393`, `0x6eca096b`, `0x6f936943`, `0xd28f49bc`, `0x8367dc5b`, `0x2f88e121`); three-round byte transforms with `(cl, ebx)` = `(6, 0xf8790903)`, `(4, 0x504f37e9)`, `(3, 0x9a1b1beb)`. Output: 707,072-byte PE32, SHA-256 `df9a5f17…9204992`. | `[S]` `pool_manifest.json`; `[E]` pool decode gates |
| **L-19** | Anti-replacement binding | Keystream derivation incorporates a rolling hash over the pool and the genuine `libvlcdatutosi.dll` PE descriptors; replacing or modifying the genuine DLL corrupts payload decryption. | `[S]` `README.md` §9; `pool_manifest.json` |

### 5.6 Manual mapping and loader evasion

| ID | Capability | Mechanism / artifact | Evidence |
| :--- | :--- | :--- | :--- |
| **L-20** | Manual-map injection | Maps the PE32 stealer into the host `vlc.exe` at `0x4032e160` (heap-layout dependent; calibrated `0x40330fe0`), resolves imports, copies sections, applies relocations, then invokes it. No disk drop of the payload. | `[S]` full-chain / `README.md` §10.7; **not** observed in the emu36 path (decoy maze blocks runtime init) |
| **L-21** | Header and import wiping | The payload PE has `TimeDateStamp=0`; Rich header, Debug/CV, Imports, Exports, TLS and IAT are wiped; entry point `0xce4e261d` is outside the image (decoy). | `[S]` `pe_parse.json`, `imports_exports.txt` |
| **L-22** | Process-name disguise | Payload masquerades as `RtkAudioService.exe` (Realtek HD Audio Manager v10.0.22631.4993) and contains plaintext decoy audio-service log strings in `.data` (e.g. `Initializing audio subsystem...`, `Default device: Speakers (Realtek)`, `Sample rate: 48000 Hz`). | `[S]` `config_findings.md` §1 |
| **L-23** | Anti-analysis / decoys | PCI enumeration, firmware tables, `NtQuerySystemInformation`, `NtQueryInformationProcess`, thread-hide, Dr-register checks, timing checks, `C:\Zooec4` marker probe, SSN-stub integrity, case-variant module probing; parity-gated decoy PRNG at `0x403c0860` with `int 0x29`/`int3` fast-fails at 15 call sites. | `[S]`/`[E]` `activity_inventory.md` §6; `deployment_sequence.md` §5b |

---

## 6. Stage 3 — In-memory Rust stealer

Source: `README.md` §§11–13, 28–32, `MALWARE_BEHAVIOR_REPORT.md` §4, `browser_theft_findings.md`, `payload_iocs.json`, `native_slots.json`, `tasking_map.json`.

### 6.1 Execution, injection and native API surface

| ID | Capability | Mechanism / artifact | Evidence |
| :--- | :--- | :--- | :--- |
| **P-01** | In-process payload execution | 32-bit PE32 runs inside the `vlc.exe` host after manual mapping; native calls go through its own Hell's Gate wrappers (`0x451xxx`), not the Win32 IAT. | `[S]`; manual map itself `[S]`/full-chain |
| **P-02** | Native API slot table | Slot table at `0x4cf000` includes `CreateProcessW`, `WriteFile`, `CreateThread`, `CreatePipe`, `WideCharToMultiByte`, `GetEnvironmentVariableA`, `GetExitCodeProcess`, `GetOEMCP`, `GetTickCount`, `SetHandleInformation`, etc. | `[S]` `native_slots.json` |
| **P-03** | Process / pipe / thread execution | Process executor `0x420f90` creates child processes through native wrappers (`0x45134d`, `0x451401`) and can capture child stdio through pipes; `CreateThread`/`NtCreateThreadEx` start workers. | `[S]`; evidenced API roles |
| **P-04** | Shell / installer launchers | Dispatcher `0x4209a0` routes a mode byte: `'1'` direct run; `'2'` `conhost.exe --headless`; `'3'` `SysWOW64\rundll32.exe <dll>,#1`; `'4'` PowerShell; `'5'` unhandled; `'6'` `System32\msiexec.exe /i <msi> /qn /norestart`. | `[S]` `tasking_map.json` |
| **P-05** | PowerShell execution | Supports `-File <script>` (`0x46c307`, template `" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "`) and `-Command` with base64 stdin decoded into `[scriptblock]::Create(...)`; uses `\Sysnative\WindowsPowerShell\v1.0\powershell.exe`. | `[S]` |
| **P-06** | Task / command executor | `0x421fde`/`0x422xxx` reads files, spawns processes and calls the launcher with dynamic modes; first-byte comparisons against `'2'` and `'4'`; `.exe`/`.ps1` extension strings. The data source (C2 vs work items) is unresolved. | `[S]` partial |

### 6.2 Anti-analysis and environment checks

| ID | Capability | Mechanism / artifact | Evidence |
| :--- | :--- | :--- | :--- |
| **P-07** | VM / sandbox discovery | PCI device enumeration via `SYSTEM\CurrentControlSet\Enum\PCI`; `GetSystemFirmwareTable`/`EnumSystemFirmwareTables`; `NtQuerySystemInformation`; CPU vendor path; `sgdt` GDT-base probe. | `[S]` `activity_inventory.md` §6 |
| **P-08** | Debugger / hook detection | `NtQueryInformationProcess`, `NtSetInformationThread` (hide from debugger), `NtQueryInformationThread`, `NtGetContextThread` (Dr registers), timing trio (`GetTickCount`, `QueryPerformanceCounter`, `GetThreadTimes` + `NtDelayExecution`), `IsDebuggerPresent`, `SetUnhandledExceptionFilter`. | `[S]`/`[E]` |
| **P-09** | Environment marker probe | `GetFileAttributesW(C:\Zooec4)` / `ZOOEC4` marker; presence may indicate an already-infected host or a sandbox tripwire. | `[S]` |
| **P-10** | Module-name case probing | Probes the loaded-module set in four case variants (`kernel32`, `ntdll`, `advapi32`, `user32`, `gdi32`, `shell32`, `ole32`, `oleaut32`, `winmm`, `mpr`, `ws2_32`, `wininet`, `wintrust`, `crypt32`, `shlwapi`, `version`, `userenv`, `netapi32`, `iphlpapi`, `dnsapi`, `psapi`, `dbghelp`, `secur32`, `shcore`, `libvlc`, `libvlcdatutosi`, `libvlccore`) to detect fake/redirected modules. | `[S]` `activity_inventory.md` §5 |
| **P-11** | Decoy / fast-fail maze | 128-bit PRNG at `0x403c0860` (seed `9c8c1aec 6dac5a12 95633f2a 490f676c`) never advances naturally; parity checkers `0x4037c748`/`0x4037c847` gate 15 call sites; `int 0x29`/`int3` terminate decoy/error paths. Fires before payload runtime init. | `[S]`/`[E]` |

### 6.3 Host discovery and collection

| ID | Capability | Mechanism / artifact | Evidence |
| :--- | :--- | :--- | :--- |
| **P-12** | Machine identity | Reads `\Registry\Machine\SOFTWARE\Microsoft\Cryptography` (MachineGuid parent), `\Registry\Machine\HARDWARE\DESCRIPTION\System\CentralProcessor\0` (CPU vendor), `\Registry\Machine\SOFTWARE\Microsoft\Windows NT\CurrentVersion` (OS version); zero-GUID template; `Domain` token; environment variables `TEMP=`, `USERNAME=`, `USERPROFILE=`, `COMPUTERNAME=`. | `[S]` `payload_iocs.json`; `README.md` §13.1 |
| **P-13** | Telemetry schema | Serializers at `0x436980` and `0x456f00–0x457f00` build keyed objects with fields such as `l`, `r`, `hi`, `lu`, `ls`, `lt`, `li`, `g`, `cp`, `bv`, `p`, `null`, `WORKGROUP`, and version string `4.6.7-alpha1`; map inserts, not literal JSON text. Exact field semantics are not proven. | `[S]` `browser_theft_findings.md` |
| **P-14** | Chromium theft | Profiles `Default`, `Profile 2/3/6/8/16`, `Guest Profile`, `System Profile`; `Login Data` (+ For Account), `Web Data`, `History`, `Cookies`/`Network\Cookies` (+ `-wal`/`-shm`/`-journal`), `Local State` (encrypted_key packaged raw as `localstate.key`), extension IndexedDB / Local Storage / Sync Extension Settings / Ext. | `[S]` `README.md` §30 |
| **P-15** | Firefox theft | `profiles.ini`/`\Profiles` enumeration; `prefs.js` parsing for `extensions.webextensions.uuids`; `logins.json`, `key4.db`, `key3.db`, `cert9.db`, `cookies.sqlite`, `places.sqlite`, `formhistory.sqlite` (+ sidecars); `\moz-extension+++<uuid>^userContextId=...\idb` staging. | `[S]` `README.md` §30 |
| **P-16** | Cursor / VS Code token theft | Walks `\AppData\Roaming\Cursor\User\globalStorage\state.vscdb` `ItemTable` with a SQLite b-tree reader; extracts `accessToken`/`refreshToken` into `tokens.txt`. | `[S]` `browser_theft_findings.md` |
| **P-17** | Steam collection | Reads `HKLM\SOFTWARE\WOW6432Node\Valve\Steam\InstallPath`; collects `loginusers.vdf`, `local.vdf`, `config`; loads `crypt32.dll` consistent with token decryption (exact API unproven); staging `o/41/tokens.txt`. | `[S]` `browser_theft_findings.md` |
| **P-18** | BIP39 seed / mnemonic theft | Complete English BIP39 wordlist (2,048 words) embedded XOR-`0xA7` at `0x4748cc`, decoded at `0x415c59` into `[0x4b05a0]`; word-offset table at `0x471c0c`; assembles 12–24-word mnemonics; validation is dictionary membership + word count, no checksum step found. | `[S]` `README.md` §29 |
| **P-19** | Seed / password staging | Separate buckets: `g/extension/seeds` (line bucket), `g/extension/seeds_unverified` (mnemonic word bucket, gated by a non-empty word sequence), `g/extension/passwords` (separate line bucket); archive uploaded only if a bucket is non-empty. | `[S]` `browser_theft_findings.md` |
| **P-20** | Recursive file grabber | NT directory walker `0x411794` (`NtCreateFile`-shaped `0x4516d4`, dir query `0x4517c3`, `FILE_BOTH_DIR_INFORMATION` parsing); 99-token **exclude** list at `0x411e5a–0x413793` applied case-insensitively by extension; 34 separately decoded extension-like tokens (`.lnk`, `.exe`, `.ps1`, `*.exe`, and 30 bare extensions such as `ocx scr mst bat psm1 vbs vbe obj pdb img vmdk wim cache swp log evtx mdmp webloc eot mp4 wmv ogg webm tiff raw nef less pyc ini cat`). Direction per individual token is not proven. | `[S]` partial |
| **P-21** | Shortcut / UNC normalization | `.lnk` resolution through `IShellLinkW`/`IPersistFile`: `Load` (vtable +0x14), `GetPath` (+0xc), `Release` (+8); resolved targets prefixed with `\??\UNC\`; no share discovery or lateral movement. | `[S]` |
| **P-22** | Screenshot capture | Full-screen GDI capture at `0x413993`: `GetDC(NULL)`, `NtGdiGetDeviceCaps` HORZRES/VERTRES, `CreateCompatibleDC`/`CreateCompatibleBitmap`/`SelectObject`, `BitBlt` with `SRCCOPY + CAPTUREBLT` (`0x40cc0020`) and fallback `SRCCOPY`; BMP path builds a `BM` header + `BITMAPINFOHEADER` + `GetDIBits`; JPEG path uses GDI+ (`GdiplusStartup`, `GdipCreateBitmapFromGdiDib`, `GdipSaveImageToStream`, encoder CLSID `557cf401-1a04-11d3-9a73-0000f81ef32e`). Both branches ZIP-add (`0x454d50`), finalize (`0x4550b8`) and upload (`0x43bd6f`). Staged as fixed `g/screen/screen.bmp` / `g/screen/screen.jpg`; `0x40eff0` is a string decryptor, not a random-name generator. | `[S]` confirmed; external task trigger unresolved |
| **P-23** | Registry read surface | Path strings for PCI enumeration, services, Cryptography, CentralProcessor, CurrentVersion, `Tcpip\Parameters`, `App Paths` (native + WOW64), Steam `InstallPath`. No write-capable registry API appears in malware-derived artifacts. Caveat: registry read APIs are named in the API inventory but are not located in structured evidence; actual read calls are less firmly proven than the path strings. | `[S]`; write absence `[S]` |

### 6.4 Cryptography

| ID | Capability | Mechanism / artifact | Evidence |
| :--- | :--- | :--- | :--- |
| **P-24** | Per-run traffic keys | Key schedule `0x447c21` (hash `0x446717`, mixer `0x4470fe`) seeds from volatile `KUSER_SHARED_DATA` dword `[0x7ffe0330]`; writes session keys at `0x4ca924–0x4ca930` (captured `0x2d323b43`, `0xedd2a101`, `0x00000001`, `0x1b04dc66`); derived slots `0x4ca984–0x4ca9b0`. | `[S]`/`[E]` `config_crypto.md` §7 |
| **P-25** | Custom worker hash | SHA-256-like compression loop `0x1001fb10–0x1001fce4`; standard message schedule, but each round adds `rol((t | 1) * C, t & 0xf) ^ KT[t]` with per-message `C`; captured `C=0x3e3f2a7d` reproduces all 64 standard SHA-256 `K` words. | `[S]`/`[E]` `step3_hash_transcription.md` |
| **P-26** | AES-256-GCM config | Envelope and key as in L-14; config is authenticated and re-encrypted after use. | `[S]`/`[E]` |
| **P-27** | Seed-word crypto context | BIP39 wordlist and mnemonic assembly as in P-18; no checksum validation step found. | `[S]` |

### 6.5 Staging and exfiltration

| ID | Capability | Mechanism / artifact | Evidence |
| :--- | :--- | :--- | :--- |
| **P-28** | In-memory ZIP builder | `0x454d50` emits local headers (`PK\x03\x04`); `0x4550b8` writes the central directory. Entries include `g/extension/seeds`, `g/extension/seeds_unverified`, `g/extension/passwords`, `tokens.txt`, `\uuid.txt`, `localstate.key`, and screenshot files. | `[S]` |
| **P-29** | Raw AFD sockets | Opens `\Device\Afd\Endpoint` with `NtCreateFile`; no `ws2_32`; worker threads via `NtCreateThreadEx` (`0x43af80`) and `RtlCreateUserThread` (`0x44d218`). | `[S]` |
| **P-30** | Channel A upload ring | Socket `[0x4c4c90]`; 0x400-entry `{ptr,size,dest}` ring at `0x4c4cf0`; producer `0x43b8f7`; consumer `0x43c215`; completion via `NtSetEvent` (`0x45136a`); one-shot AFD send worker `0x43af80` issues `NtDeviceIoControlFile` `0x451772` with `IOCTL_AFD_SEND`. | `[S]` |
| **P-31** | Channel B pack-and-upload | Socket `[0x4caa44]`; 8-slot dword ring at `0x4caa54`; consumer `0x44d42d` stages a ring entry into a ZIP (`0x454d50`), finalizes it (`0x4550b8`), and calls upload sink `0x43bd6f(dst=[0x4caae8], zip)`; thread entry `0x44d218` spawned via `RtlCreateUserThread` at `0x44d1fc`. | `[S]` partial; upload request not captured |
| **P-32** | DoH resolution | Direct connections to literal public resolvers: `8.8.8.8`/`8.8.4.4` (`Host: dns.google`) and `1.1.1.1`/`1.0.0.1` (`Host: cloudflare-dns.com`); genuine DoH `POST /dns-query`, `Accept`/`Content-Type: application/dns-message`, A/IN question; resolver literals decoded at runtime by `0x40201a`; connect function `0x43b46e`. | `[S]`/`[E]`; captured request 175 B `[E]` |
| **P-33** | C2 check-in | `GET / HTTP/1.1` + `Host` + `Connection: close`, **no User-Agent**; captured 64 B; Host value `audit.zenlinkrtu.cc` is a **primed** value in the capture, not independently decoded. | `[E]`/`[F]` `c2_request_capture_forced.json` |
| **P-34** | TLS / SSPI | Schannel TLS via `Microsoft Unified Security Protocol Provider`; `sspicli.dll`, `bcryptprimitives.dll`, `advapi32.dll`, `secur32.dll`; `InitializeSecurityContextA` at `0x470700`; TLS function table `0x4706f0–0x470760`. Captured SNI `dns.google` is a runtime TLS string, not the C2 endpoint. | `[S]`/`[E]` |
| **P-35** | Response extractor / wipe | `0x40b766` decrypts via Schannel; parser `0x40b91e` finds `\r\n\r\n`, parses status/headers (`0x40c80a`), stores body at `[ctx+0x6c]`/`[ctx+0x70]`; `0x434338` extracts between `r.]` and `)0(`, base64-decodes at `0x464dd0`, and `0x4639bb` **wipes and frees** decoded data ≥ `0x10` bytes. The `< 0x10` path is `strlen` (`0x46a763`) + IPv4 syntax validation (`0x4344c7`); candidate IP rotation, no live consumer shown. | `[S]`/`[E]` `P2_STATUS.md` |
| **P-36** | Inbound task dispatch (protocol map) | Dispatcher `0x40d800` switches on a caller-supplied mode byte (0–8), not response content; mode 0 reads once-cache `[0x4ab31c]` and enters VM `0x40f4bd`; mode byte written once at `0x40d4cb`; only callers pass `0` (`0x43426a`) or `2` (`0x401afe`), so modes 1 and 3–8 are statically unreachable. VM handler table `0x470f20` (32 encoded dwords) resolves through runtime-populated second table `0xe593688`; record grammar unknown. | `[S]`; inbound server data `[U]` |
| **P-37** | HTTP upload framing | Decoded HTTP/1.1 vocabulary includes `POST`, `chunked`, `Transfer-Encoding`, `Content-Length`, `Host`, and `close`; the upload rings feed the AFD send path. The exact request line/body of a captured upload was not reconstructed. | `[S]`; upload `[S]` partial |
| **P-38** | Static C2 seed | `llm.irongatepfs.cc` decoded at `0x448f43` from blob `0x489c00` (helper `0x418060`, seed `0xec6bdaf7`), stored at `[0x4ca958]`; no full URL/port recovered. `audit.zenlinkrtu.cc` and `typekit.net` are carried-forward/primed, not independently decoded. | `[S]`; primed `[F]` |

**Domain provenance note.** `README.md` §12.1 lists `llm.irongatepfs.cc`, `audit.zenlinkrtu.cc` and `typekit.net` as domain-shaped strings. The later provenance review (`c2_request_capture.md`) treats only `llm.irongatepfs.cc` as independently decoded; the other two are carried-forward/primed values. The captured C2 `Host` uses the primed value `audit.zenlinkrtu.cc` and is therefore `[F]`, not a confirmed live endpoint.

---

## 7. Consolidated capability matrix

| Category | Capabilities present | Status / evidence |
| :--- | :--- | :--- |
| **Initial access / execution** | Lure archive → Ren'Py `Setup.exe` → malicious `script.rpyc`; side-loaded VLC; manual-mapped stealer; launchers for cmd, conhost, rundll32, PowerShell, msiexec. | Stage 1 `[S]` listing; loader `[S]`/`[E]`; payload launchers `[S]` partial |
| **Defense evasion** | Export forwarding, genuine VLC metadata, unsigned proxy, once-latch, environment gate, lazy fragments, custom resolver, Heaven's Gate, `.rdata` unlock, AES-GCM config, anti-replacement binding, header wipe, RtkAudioService disguise, decoy audio strings, MotW strip, random filenames, batch REM injection, detached launch, anti-VM/anti-debug. | `[S]`/`[E]` |
| **Discovery** | PCI/device enumeration, firmware tables, system information, CPU/OS identity, MachineGuid parent, environment variables, registry paths, file-system walk, browser profile enumeration. | `[S]`; some checks `[E]` |
| **Credential access** | Chromium Login Data/Web Data/Cookies, Firefox logins/key DBs/cookies, Cursor tokens, Steam data, BIP39 seed phrases, staged passwords. | `[S]` |
| **Collection** | Recursive file grabber with 99-token exclusion list; `.lnk`/UNC normalization; screenshot capture (GDI/GDI+); in-memory ZIP packaging. | `[S]`; screenshot confirmed; file-grabber direction partial |
| **Command and control** | Raw AFD sockets, DoH to public resolvers, HTTPS/SSPI, C2 GET, HTTP vocabulary (POST, chunked, Content-Length, Host, close), per-run keys. | Mechanism `[S]`/`[E]`; live endpoint `[U]` |
| **Exfiltration** | Channel A ring + AFD send; Channel B ZIP pack + upload sink; archive-internal staging names. | `[S]` partial; no captured upload |
| **Impact** | No ransomware, disk encryption, service/task persistence, lateral movement or destructive host action evidenced. C2 response buffer is wiped/freed. | `[S]`/`[E]`; persistence confirmed-none |
| **Inbound control** | Dispatcher modes 0–8 and launcher modes `'1'`–`'6'` exist; mode byte is caller-supplied; response channel is wipe-only; VM grammar and executor source unknown. | `[S]` partial; inbound `[U]` |

### 7.1 ATT&CK-style mapping (capability, not observed intrusion)

| Tactic | Technique / capability | Evidence |
| :--- | :--- | :--- |
| Execution | User execution of repacked game; command execution via `cmd`, `conhost`, `rundll32`, PowerShell, `msiexec` | `[S]` |
| Defense Evasion | DLL side-loading; obfuscated/encrypted artifacts; reflective/manual mapping; direct syscalls; anti-VM/anti-debug; MotW bypass; masquerading | `[S]`/`[E]` |
| Credential Access | Browser credential/cookie theft; token theft; seed-phrase theft | `[S]` |
| Discovery | System/OS/CPU/registry/file-system discovery | `[S]` |
| Collection | Local file collection; screen capture (GDI/GDI+); archive creation | `[S]` confirmed; file-grabber direction partial |
| Command and Control | Web protocols; DNS-over-HTTPS; TLS | `[S]`/`[E]`/`[F]` |
| Exfiltration | C2 channel and ZIP upload ring | `[S]` partial |
| Impact | None evidenced | `[S]`/`[E]` |

---

## 8. What is not evidenced / what was disproven

These are **evidence-bounded** conclusions: absence in the committed artifacts is not proof that a future build cannot add them.

| Claim | Verdict | Basis |
| :--- | :--- | :--- |
| Clipboard theft | **Not evidenced in this variant** | No clipboard string or evidenced clipboard API in malware-derived artifacts; clipboard APIs are inventory-only. Clipboard strings in genuine `libvlccore` are host VLC code. |
| Crypto-wallet application theft (MetaMask, Electrum, Exodus, etc.) | **No wallet product names decoded** | No wallet brand, extension ID or wallet-specific parser. BIP39 seed/mnemonic theft is present. Chromium extension `IndexedDB`/`Local Storage` is copied wholesale, so wallet-extension data can be captured opportunistically; no wallet-specific parsing/decryption is evidenced. |
| Chromium App-Bound Encryption decryption / ABE bypass | **Not evidenced** | `encrypted_key` is packaged still encrypted as `localstate.key`; `APP_BOUND_ENCRYPTED_KEY` is unreferenced. `BOUND`/`ENCRYPTED`/`IElevator` are markers only. Browser store collection remains confirmed under `P-chromium`. |
| Discord / Telegram token theft | **Not evidenced as dedicated theft** | No Discord/Telegram product string, `tdata` path or dedicated parser. Generic Chromium `Local Storage\leveldb`/`IndexedDB` copying can capture a Discord web token if present; Telegram Desktop is not targeted. |
| Steam theft | **Evidenced** | `Valve\`, `Steam`, `InstallPath`, `users`, `AccountName`, `loginusers.vdf`, `local.vdf`, `config`, staging `o/41/tokens.txt`; `crypt32.dll` loaded. |
| Keylogger | **Not evidenced** | No keyboard hook/`GetAsyncKeyState` string or evidenced API; keyboard APIs are inventory-only. Genuine VLC `keyboard-events` strings are host code. |
| Webcam / microphone capture | **Not evidenced** | No capture API/string in the decoded layer. `Microphone Array Processing` at VA `0x48833e` is `0x20` Realtek decoy vocabulary, not capability. |
| UAC bypass / privilege escalation | **Not evidenced** | Manifest is `asInvoker`; no `runas`/`fodhelper`/`sdclt`/`cmstp`/`ShellExecute`/`AdjustTokenPrivileges` strings; `NtOpenProcessToken` has an unreferenced syscall stub (`0x451439`) but no caller; `NtAdjustPrivilegesToken` and `NtQueryInformationToken` are not resolved; launcher has no runas mode. eSentire's token check is an anti-sandbox gate in a different build. |
| Reverse shell | **Not evidenced** | Command execution exists (`CreateProcessW`, `CreatePipe`, PowerShell, `cmd`, `conhost`, `rundll32`, `msiexec`), but `CreatePipe` is the PowerShell stdin feeder; the only `Accept` string is the HTTP header token at `0x401998`, not a listening socket; no `WSASocket`/`listen`/`accept` or socket stdin/stdout bridge. |
| Ransomware / disk encryption | **Not evidenced** | No ransom, file-encryption or disk-encryption API. Crypto is AES-GCM config and SHA-256 workers. `RECOVER` at `0x488862` is `0x20` decoy; `BOUND`/`ENCRYPTED` are Chromium cookie markers. |
| Persistence (Run keys, services, tasks, WMI, COM, Startup) | **Confirmed none in artifacts** | No write-capable autostart API evidenced; registry-write names are inventory-only; no Run/Winlogon/AppInit/Startup/service/task/WMI-consumer string. `WMI Class Schema Extension` (`0x4894d8`) is `0x20` decoy vocabulary. Host BAM/process-tree claims are incident-account only. |
| LSASS / SAM / minidump credential dumping | **Not evidenced** | No `lsass`/SAM/`MiniDumpWriteDump`/`comsvcs` string or dump API. `dbghelp` is a module-name probe; `dmp`/`mdmp` are file-extension tokens, likely exclusions. Genuine `vlc.exe`'s `MiniDumpWriteDump` is host crash-reporter code. |
| Process hollowing of `notepad.exe` / `segoeui.ttf` | **Not evidenced** | Both are read-only entropy/integrity sources: opened, `0x40` bytes read, hashed into key state; no mapping/write/execution. `NtResumeThread` is a created-thread resume in the launcher path, not hollowing. |
| Injection into `svchost.exe` / `explorer.exe` | **Unknown (payload-side `dllhost.exe` injector evidenced)** | No svchost/explorer target string; `NtWriteVirtualMemory`, `WriteProcessMemory`, `VirtualAllocEx` and `CreateRemoteThread` are not evidenced. A create-suspended `SysWOW64\dllhost.exe` + APC injector is statically resolved in the payload (`0x420630`: `CreateProcessA` suspended -> RWX section -> map into child -> `NtQueueApcThread` -> `NtResumeThread`), and `NtOpenProcess` is used at five sites incl. `PROCESS_DUP_HANDLE` + `NtDuplicateObject` (`AMATERA_TRIAGE_LOG.txt` STEP 14). `NtCreateThreadEx` is the local AFD worker; `RtlCreateUserThread` is the local channel-B send loop; `NtSetContextThread` is self-thread Dr-register anti-debug. Manual map into `vlc.exe` is proven; svchost/explorer injection is incident-account only. |
| Defender name `Trojan:Win64/AcrStealer.BB!MTB` | **Unknown** | Incident account only; not derived from artifacts. |
| 64-bit browser module | **Not found** | All committed binaries are PE32/i386; zero PE32+ headers. No `chrome.exe`/`msedge.exe`/`--user-data-dir`/`--remote-debugging-port`. `x64`/`x32` at `0x456bc6`/`0x456c01` are telemetry labels, not a module. |
| Network share discovery | **Not evidenced** | `\??\UNC\` only normalizes `.lnk` targets (`IShellLinkW`/`IPersistFile`); no share enumeration or discovery exists. |
| Live C2 URL / port / campaign ID / target list | **Unknown** | Only a static domain seed and protocol vocabulary recovered. |
| Inbound server tasking | **Unknown** | Dispatcher/launcher map exists; response path wipe-only; VM grammar and executor source unresolved. |
| Family name | **Unconfirmed** | Medium-confidence ACR / Amatera + MawaStealer cluster assessment; not code-proven. |

The per-claim evidence is reproduced in `analysis/emu/capability_negative_scan.md` (static only): malware-derived artifacts are separated from genuine VLC binaries, raw `.rdata` hits are classified by xref and by the `0x488200-0x489a00` `0x20` Realtek decoy range, and inventory-only API names are not counted as capabilities. The JSON `not_evidenced` register also records BIP39 checksum validation and headless Chrome/Edge execution as sub-capability negatives.

---

## 9. Unknowns and evidence gaps

| Unknown | Why it matters | Current state |
| :--- | :--- | :--- |
| Live C2 URL, port, path | Needed for blocking/attribution | Only `llm.irongatepfs.cc` statically decoded; no full URL; captured Host is primed `[F]`. |
| Primary / fallback / exfil roles of the domain seeds | Distinguishes C2 from decoy/fronting | Not settled; `audit.zenlinkrtu.cc` and `typekit.net` are carried-forward/primed, not independently decoded. |
| VM handler identities and record grammar | Needed to prove inbound tasking | Handler table `0x470f20` is encoded; second table `0xe593688` is runtime-populated. |
| Executor route-table input provenance | Distinguishes C2 tasks from work items | Only `[[esp+0xc]]` compared against `'1'`/`'2'`/`'4'`; data source unresolved. |
| Inner config semantics / `0x3f` tag | Needed to reconstruct full task model | Work-item templates are `0xC0` bytes; field meanings partly unknown. |
| Exact `0x4cf000` slot names | Native API surface completeness | 49/56 SSN slots named; `0x451210` likely `NtClose`, `0x451772` 10-arg unresolved. |
| Browser target list / product names | Scope of credential theft | Chromium/Firefox/Cursor/Steam paths present; exact product/version targeting not enumerated. |
| Screenshot task trigger / reachability | Confirms the capture path is reachable | Capture/encoder chain resolved 2026-12-16 (GDI/GDI+); function `0x413993` has no static caller/xref, so the task ID / function-table entry is unresolved. |
| Upload request format | Confirms exfil channel | ZIP builder and sink mapped; no captured upload. |
| 64-bit browser module | Possible broader targeting | Not found in committed artifacts. |
| Family / campaign identity | Attribution | No campaign ID or build tag; cluster assessment only. |

---

## 10. Detection and response summary

Full detail: `DEFENSE.md`. The durable signals are behavioral, not file-hash-only.

| ID | Detection | Why it works |
| :--- | :--- | :--- |
| **D1** | VLC-family process connecting directly to public DoH resolvers (`8.8.8.8`, `8.8.4.4`, `1.1.1.1`, `1.0.0.1`) | The payload bypasses the OS resolver and speaks DoH itself. |
| **D2** | Side-loaded VLC bundle: unsigned `libvlc.dll` forwarding exports to `libvlcdatutosi.dll` | The forwarding proxy and renamed genuine DLL are unusual and durable. |
| **D3** | Raw AFD endpoint creation from a non-browser process | `\Device\Afd\Endpoint` via `NtCreateFile` with no `ws2_32` is high-value EDR telemetry. |
| **D4** | Bare C2 check-in (`GET /`, no User-Agent) | Supporting only; requires TLS breakup. |
| **N1–N5** | Raw AFD socket; direct public DoH; DoH shape without User-Agent; bare check-in; DoH lookup of the C2 domain | Network-layer counterparts of D1–D4. |
| **H1–H4** | Side-loaded VLC; self-modifying `.rdata`; anti-analysis probes in a VLC process; manual mapping into VLC | Host-layer counterparts. |

**What does not work cheaply:** file-hash-only detection (the loader is unsigned but the host and genuine DLLs are signed), generic "VLC is running" alerts, and waiting for a full C2 URL (the endpoint is not statically present).

**Response:** treat a host with the side-loaded bundle plus raw-AFD/DoH behavior as compromised; isolate, preserve memory/EDR telemetry, rotate browser, Steam, Cursor, API and wallet credentials from a clean device, and rebuild rather than clean.

---

## 11. Artifact index

| Artifact | Role |
| :--- | :--- |
| `README.md` | Primary verified report, Parts I–V, including corrections and §36–37. |
| `MALWARE_BEHAVIOR_REPORT.md` | Structured behavior inventory with evidence grades and §4.9 API roles. |
| `DEFENSE.md` | Detection set D1–D4, N1–N5, H1–H4 and limitations. |
| `analysis/emu/capability_inventory.json` | 49-entry capability catalogue used as the backbone of this report. |
| `analysis/emu/tasking_map.json` | Machine-readable dispatcher, launcher, VM and client state machine map. |
| `analysis/emu/native_slots.json` | Resolved native API slot identities. |
| `analysis/emu/config_crypto.md` | AES-256-GCM envelope, key, blobs and re-encryption. |
| `analysis/emu/deployment_sequence.md` | Loader chain, pool decode, gates, per-run keys, SSPI setup. |
| `analysis/emu/work_items.md` | Deserializer / `0xC0` work-item templates and the 24-vs-2 correction. |
| `analysis/emu/activity_inventory.md` | Full activity target inventory and anti-VM/anti-debug list. |
| `analysis/emu/browser_theft_findings.md` | Browser/app theft, wrappers, C2, staging, launchers, TLS and upload rings. |
| `analysis/emu/c2_request_capture.md` | DoH/GET capture results and domain-provenance correction. |
| `analysis/emu/P2_STATUS.md` | Inbound tasking verdict and static T1–T9 map. |
| `analysis/emu/payload_iocs.json` | Decoded domain/path/artifact provenance. |
| `analysis/emu/apiname_map.json` | 1,285-name API inventory with 94 evidenced / 1,191 inventory-only. |
| `analysis/emu/evidenced_api_analysis.json` | Per-name roles for the 94 evidenced APIs. |
| `analysis/emu/pool_manifest.json` | Chunk assembly, decode stages, hashes and gates. |
| `analysis/emu/export_diff.json` | Trojan-vs-genuine export comparison. |
| `analysis/samples/renpy_loader/script_rpyc.py` | Stage 1 dropper listing (never executed). |
| `analysis/emu/restore_local_inputs.py` | Hash-verified local restore of live binaries from committed hex dumps. |

---

## 12. Reproducibility and handling

1. Restore local inputs (hash-verified): `python3 analysis/emu/restore_local_inputs.py`.
2. Emulation and decode scripts are in `analysis/emu/`; all network I/O is black-holed or synthetic.
3. Do not execute the sample as a process. Do not treat `[F]` domains or synthetic server data as real infrastructure.
4. The live binaries (`recon4.bin`, `pool_decoded.bin`, drop binaries) remain uncommitted; only hex dumps and analysis artifacts are in the repository.
5. Evidence grades are preserved per conclusion. Where this report says "confirmed", it means confirmed in the artifacts, not observed on a live victim host.

---

*End of report. This synthesis adds no new dynamic claims beyond the committed artifacts; all addresses are virtual addresses in the stated image bases (`0x10000000` loader, `0x400000` payload link base) unless marked as runtime/heap addresses.*
