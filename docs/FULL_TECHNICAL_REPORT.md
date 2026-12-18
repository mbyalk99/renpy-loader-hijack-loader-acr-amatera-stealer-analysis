# MALWARE_REPORT

**Multi-Stage Infostealer Campaign: FM 27.1.1 Repack (Ren'Py) -> VLC 3.0.21 DLL Side-Loading -> Rust Stealer Payload**

| Metadata | Value |
| :--- | :--- |
| **Report Date** | 2026-12-13 |
| **Primary Sample** | FM 27.1.1 repack (`football-manager-27-v27-1-1-hypervisor-multi20-elamigos.zip`, ~900 MB ZIP archive) |
| **Stage-2 Component** | Trojanized VLC 3.0.21 bundle (`_ho_extract` / `261207-f4ckdsgw6l_pw_infected.zip`) |
| **Suspected Family** | ACR / Amatera + MawaStealer cluster (Rust PE32 payload; medium confidence for cluster, unconfirmed family name) |
| **Image Bases** | `0x10000000` (outer `libvlc.dll` loader), `0x400000` (`w83THiByz.exe` / `vlc.exe` host & mapped payload) |
| **Methodology** | Static PE triage, Cutter/Capstone disassembly, Unicorn x86 emulation, and cryptographic reconstruction (zero execution) |

> **WARNING:** This repository is a defensive malware-analysis archive. It contains hex dumps and decoded artifacts of a live infostealer, including `analysis/emu/pool_decoded_bytes.txt` (a hex dump of the stealer PE32 with its PE header region zeroed). Treat every binary-derived artifact as live malware, never execute it, and open it only in an isolated analysis environment.

### Epistemic & Citation Conventions
- **Part I** records the end-to-end incident account supplied by the repository owner (2026-12-13) from prior local reverse engineering of the Stage 0/1 Ren'Py dropper (`FM 27.1.1` / `libwin.rpa`). Claims cross-checked against committed repository artifacts are marked **`match`** or **`not found in artifacts`** (`not found` means only that the committed artifact set does not contain them).
- **Parts II–IV** are a strict synthesis of committed repository artifacts and static/trace session measurements. Every claim cites its source artifact and virtual/relative address (`VA` / `RVA`). Items not settled by the evidence are explicitly marked **`unknown`**.

### End-to-End Attack Chain Overview

```text
[Stage 0: Lure Archive]
  football-manager-27-v27-1-1-hypervisor-multi20-elamigos.zip (~900 MB)
       │
       ▼
[Stage 1: Repacked Ren'Py Dropper]  (Part I — Incident Account & script_rpyc.py)
  Setup.exe -> libwin.rpa (malicious script.rpyc)
    ├─ Reads hidden dotfile (.ega), Base64-decodes + rolling-XOR (81034149...766e)
    ├─ Checks BIOS hypervisor strings; sends MAC beacon -> emac-node10.inapi.click
    ├─ Unpacks 4 VLC files into %TEMP%\tmp-<5 digits>-<12 chars>\ & strips MotW (ZoneId=0)
    └─ Launches w83THiByz.exe detached via forfiles.exe (DETACHED_PROCESS)
       │
       ▼
[Stage 2: VLC 3.0.21 DLL Side-Loading & Rust Loader]  (Parts II & IV — Artifact-Verified)
  w83THiByz.exe (signed VLC 3.0.21) side-loads unsigned libvlc.dll (3,031,040 B)
    ├─ Forwards legitimate libvlc_* exports -> libvlcdatutosi.dll (renamed genuine libvlc.dll)
    ├─ Entry 0x100965a0 (DllMainCRTStartup_12 -> fcn.10096430) -> trigger 0x100542ee (latch 0x102e2178)
    ├─ Custom export resolver (0x10088bcd), Heaven's Gate syscalls (fs:[0xC0]), .rdata unlock (+0xa7000)
    └─ Assembles 48 chunks (0xaca00 B @ 0x100ae888) -> 5-stage decode -> 707,072 B PE32 stealer
       │
       ▼
[Stage 3: In-Memory Rust Stealer & C2]  (Parts II & III — Artifact-Verified)
  Manual-maps PE32 payload into host vlc.exe @ 0x4032e160 (disguised as RtkAudioService.exe)
    ├─ AES-256-GCM config envelope (0x10080d20, key d94a2ad2...66a68) -> custom varint stream (0x10081ee5)
    ├─ Harvests Chromium/Firefox stores, Cursor tokens, screenshots, machine/UNC paths
    └─ Static C2 seed: llm.irongatepfs.cc + chunked HTTPS POST vocabulary (per-run keys from [0x7ffe0330])
```

---

# PART I — Incident Report: FM 27 Lure, Ren'Py Loader, and Multi-Stage Chain

**Source:** Incident report supplied by the repository owner (2026-12-13) based on prior local reverse engineering. Values verifiable against the committed repository artifacts are labeled **`match`** or **`not found in artifacts`**.

## 1. Incident Overview
- **Incident Type:** Multi-stage infection culminating in browser, developer-token, and host credential theft.
- **Delivery Chain:** FM 27.1.1 ZIP download -> `Setup.exe` (repacked Ren'Py engine) -> `script.rpyc` inside `libwin.rpa` -> four VLC 3.0.21 files extracted to `%TEMP%` -> `w83THiByz.exe` -> Rust stealer payload.
- **Initial Lure:** `football-manager-27-v27-1-1-hypervisor-multi20-elamigos.zip` (~900 MB archive posing as a cracked Football Manager 27 v27.1.1 installer); running `Setup.exe` executes the trojanized RenEngine loader.
- **Attack Vectors:** Ren'Py engine abuse (Stage 1), DLL search-order side-loading and export forwarding (Stage 2), and manual PE mapping with anti-analysis/parity traps (Stage 3).
- **Host Status:** Treated as unrecoverable due to fileless manual-mapped execution; full disk wipe and clean OS reinstallation required (§7).

## 2. Stage 1 — RenEngine Loader (Python Dropper)
`Setup.exe` is a repacked Ren'Py engine containing an injected malicious `script.rpyc` inside `libwin.rpa` that executes on launch. The script listing supplied by the owner is committed at `analysis/samples/renpy_loader/script_rpyc.py` (plain text, never executed):

- **Configuration & Decryption:** Locates a hidden dotfile (`glob(".*")[0]`, named `.ega` in the account), Base64-decodes it, and applies a rolling-XOR with key `81034149cd6f48c8821340204f92766e` to recover JSON specifying the Stage 2 archive name.
- **Anti-Sandbox:** Queries BIOS registry values (`SystemManufacturer`, `SystemProductName`) for virtualization/hypervisor indicators and exits silently if detected.
- **Telemetry Beacon:** Collects the host MAC address and issues an HTTP `GET` beacon to `emac-node10.inapi.click`.
- **In-Memory Unpacking:** Decrypts the Stage 2 archive in memory (`io.BytesIO`) and writes four files into `%TEMP%\tmp-<5 digits>-<12 chars>\`.
- **MotW Bypass:** Overwrites the NTFS `:Zone.Identifier` alternate data stream on each dropped file with `ZoneId=0` to strip Mark-of-the-Web warnings.
- **Detached Execution:** Invokes `forfiles.exe` with `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP` to sever the parent-child process tree so execution persists after `Setup.exe` closes. The listing also includes an HMAC time-slot password gate for `.bat`/`.cmd` payloads.

*Evidence Boundary:* Aside from `analysis/samples/renpy_loader/script_rpyc.py`, the raw Stage 1 artifacts (`libwin.rpa`, `.ega`, the encrypted Stage 2 archive, and beacon traffic) are not part of the committed binary set analyzed in Parts II–IV.

## 3. Stage 2 — VLC Side-Loading and HijackLoader
Stage 1 drops four files forming a trojanized VLC 3.0.21 bundle (analyzed in detail in Parts II and IV):

| Account Description | Committed Artifact & Static Triage Evidence |
| :--- | :--- |
| `w83THiByz.exe` (also `w83tHiByz.exe`): genuine signed `vlc.exe` host | **Match:** Genuine VLC 3.0.21 GUI executable (`969,608` B, SHA-256 `4cc729b5...925b2`, VideoLAN DigiCert signed; §9). |
| `libvlcdatutosi.dll`: genuine `libvlc.dll` renamed | **Match:** Genuine `libvlc.dll` 3.0.21 (`185,224` B, SHA-256 `4fe0bcff...2a10c`, VideoLAN DigiCert signed; §9). |
| `libvlccore.dll`: genuine VLC core library | **Match:** Genuine `libvlccore.dll` 3.0.21 (`2,680,200` B, SHA-256 `d55b5194...33107`, VideoLAN DigiCert signed; §9). |
| `libvlc.dll`: unsigned malicious proxy (314 forwarded exports, Rust loader in `DllMain`) | **Match (317 exports):** Unsigned Rust loader/stealer (`3,031,040` B, SHA-256 `5073d174...fa7af`); export directory at RVA `0x2d95a0` holds 317 exports forwarding to `libvlcdatutosi.dll` (§9, §24). |

**Cross-Referenced Execution Details:**
- **Trigger:** The first legitimate `libvlc_new` call reaches the trigger wrapper at `0x100542ee` (after `DllMainCRTStartup_12` at `0x100965a0` -> `fcn.10096430`), guarded by once-latch `0x102e2178` (§10.1).
- **Environment Gate:** A `5,300`-byte anti-VM matrix is decrypted via AES-256-GCM using key `d94a2ad2...66a68` (**match**, §10.5).
- **Injection Target:** The account reports injection into a legitimate Windows process (`svchost.exe` or `explorer.exe`) and Windows Defender detection as `Trojan:Win64/AcrStealer.BB!MTB`. Committed repository artifacts prove manual mapping of the 32-bit stealer body into the host `vlc.exe` at `0x4032e160` (§10.7), and the stealer body itself carries a create-suspended `SysWOW64\dllhost.exe` + APC-injection routine (`CreateProcessA` suspended -> anonymous RWX section -> map into the child -> `NtQueueApcThread` -> `NtResumeThread`, function `0x420630`; `analysis/AMATERA_TRIAGE_LOG.txt` STEP 14); injection into `svchost.exe`/`explorer.exe` and the Defender signature name rest on the incident account alone (representing either a separate run or a subsequent stage).

## 4. Stage 3 — Embedded Stealer
The incident account aligns with Parts II–IV on the Stage 3 payload:
- **Pool Assembly & Decoding:** 48 chunks assembled from `.rdata` (`0x100ae888`, `0xaca00` B) and decoded via a 5-stage pipeline (§11.1; `pool_manifest.json`).
- **Anti-Replacement Binding:** Keystream derivation incorporates a rolling hash over the pool and genuine `libvlcdatutosi.dll` PE descriptors; replacing or modifying the DLL corrupts payload decryption (§9; `pool_manifest.json`).
- **Decoded PE32 Output:** `707,072`-byte 32-bit PE, SHA-256 `df9a5f17615a39dedfc4d596f7ac18e5ee100c94d71d8391e1e20c9ed9204992` (**match**, §11.1, §14).
- **Disguise & Header Wiping:** Masquerades as `RtkAudioService.exe` (Realtek HD Audio Manager v10.0.22631.4993) with decoy audio logs in `.data` (`config_findings.md` §1). `TimeDateStamp` is `0`, with Rich header, Debug/CV, Imports, Exports, TLS, and IAT wiped (`analysis/emu/pe_parse.json`, `imports_exports.txt`).
- **Entry-Point Decoy:** Header `AddressOfEntryPoint` is `0xce4e261d` (out of image bounds; `pe_parse.json`), alongside parity/decoy traps (§11.4; the 2,332-candidate count is from the account).
- **Credential Harvesting:** Single-byte XOR string tables (`0x5A` / `0x4D`), browser SQLite/login stores, Chromium App-Bound Encryption markers (`BOUND` / `ENCRYPTED` / `IElevator`), and `chrome-extension://` targets (**match**, §11.1, §13.2).
- **C2 Resolution:** The account states no hardcoded URL/IP is present and C2 is resolved at runtime. Artifact analysis recovers one static domain seed (`llm.irongatepfs.cc`, §12.1) with no full URL; the live endpoint remains **`unknown`** (§12.4, §17).

## 5. Host Compromise and Persistence
- **Persistence:** No standard `Run` registry keys were created; execution artifacts appeared in Windows BAM (Background Activity Moderator).
- **Observed Host Process Tree:** `Setup.exe` -> `cmd.exe` -> `forfiles.exe` -> `w83THiByz.exe` -> injected into `svchost.exe`.
- *Artifact Note:* Emulation observed zero persistence writes, file drops, or live network calls (§20 item 10); the BAM record and `svchost.exe` child tree reflect host runtime telemetry outside the emulated path.

## 6. IOCs from the Incident Account

| Type | Value | Verification Status |
| :--- | :--- | :--- |
| **Lure Archive** | `football-manager-27-v27-1-1-hypervisor-multi20-elamigos.zip` | Not part of committed artifacts |
| **Network (Stage 1)** | `emac-node10.inapi.click` (MAC telemetry beacon) | Not found in committed artifacts |
| **Drop Path** | `%TEMP%\tmp-<5 digits>-<12 chars>\` | Not found in committed artifacts |
| **XOR Key (Stage 1)** | `81034149cd6f48c8821340204f92766e` | Not found in committed artifacts |
| **File SHA-256** | `5073d174752669b60a5b01d5653ab2736eaf1a66776d399c74448399ac5fa7af` (`libvlc.dll`) | **Match** (§9, §14) |
| **Payload SHA-256** | `df9a5f17615a39dedfc4d596f7ac18e5ee100c94d71d8391e1e20c9ed9204992` (stealer PE32) | **Match** (§11.1, §14) |
| **AES-256-GCM Key** | `d94a2ad215e42d7562c0b62faca8aae0025abd71887a0dd8630a15180cc66a68` | **Match** (§10.5, §14) |

## 7. Incident Remediation Plan
Because the stealer body was manually mapped in memory without traditional disk artifacts, the host OS is treated as compromised:
1. **Isolate:** Disconnect all network interfaces immediately.
2. **Preserve Evidence:** Export forensic logs, YARA rules, and IOC lists to a clean external drive; never transfer sample binaries to a clean system.
3. **Clean Reinstall:** Boot from trusted Windows 11 installation media, delete all existing partitions, and reinstall the OS.
4. **Rotate Credentials & Tokens:** From a known-clean device, reset passwords, revoke active sessions, and rotate API/wallet keys across Google, Microsoft, Steam, Discord, Cursor, and crypto wallets. (See §22 for read-only PowerShell triage checks.)

---

# PART II — Stage 2 Component: VLC Side-Loading and Loader Analysis

**Committed Evidence Base:**
- `analysis/emu/deployment_sequence.md`
- `analysis/emu/activity_inventory.md`
- `analysis/emu/config_crypto.md`
- `analysis/emu/work_items.md` / `work_items.json`
- `analysis/emu/step3_hash_transcription.md` / `step3_hash_validate.py`
- `analysis/emu/payload_iocs.json` / `payload_strings.txt`
- `analysis/emu/pool_manifest.json` / `pool_decoder.py`
- `analysis/REPORT.md`
- `analysis/samples/drop_bytes/README.md`, `analysis/samples/genuine_vlc_3.0.21/hashes.txt`
- Static PE/Cutter/API-trace triage of `_ho_extract` (`w83THiByz.exe`, `libvlc.dll`, `libvlcdatutosi.dll`, `libvlccore.dll`)

*(Note: Earlier session journal files `agent_log.md`, `task_a_state.md`, and `PROGRESS.txt` were removed from the repository; citations to them below are retained strictly for provenance.)*

## 8. Executive Summary
The Stage 2 component is a trojanized VLC 3.0.21 installation: the shipped `libvlc.dll` is a `3,031,040`-byte Rust loader/stealer (`5073d174...fa7af`) that manually maps a `707,072`-byte PE32 stealer body into `vlc.exe` (`analysis/emu/activity_inventory.md` §1; `analysis/emu/pool_manifest.json`). The loader conceals its payload and strings inside a `707 KB` (`0xaca00` B) encoded pool (`0x100ae888`), resolves APIs via a custom export resolver, decrypts a configuration envelope with AES-256-GCM, and deserializes it into pointer-bearing work-item templates (`analysis/emu/deployment_sequence.md` §3-5d; `analysis/emu/config_crypto.md` §1-5; `analysis/emu/work_items.md`).

The static domain seeds recovered are **`llm.irongatepfs.cc`** (`[blob 0x489c00; call 0x448f43; seed 0xec6bdaf7]`, `analysis/emu/payload_iocs.json`), **`audit.zenlinkrtu.cc`** (three globals `0x4c4b34/38/4c`, call `0x433e64`) and **`typekit.net`** (`0x433d06`, likely a probe/fronting host; role unproven), all from the expanded 361-string inventory (Part V). No full URL, IP, campaign ID, target list, or live endpoint was recovered from any authenticated plaintext or memory dump. The configuration's inner layer and work-item descriptors remain opaque at the data level. **Unknown:** the live C2 endpoint, campaign ID, and explicit target list.

## 9. Stage 2 Delivery and the VLC Bundle
The repository sample is `261207-f4ckdsgw6l_pw_infected.zip` (AES-encrypted ZIP containing nested `_ho_extract.zip`, password `"infected"`), holding four files committed only as plain-text hex dumps and never executed (`analysis/samples/drop_bytes/README.md`, `analysis/samples/drop_bytes/libvlc_exe_bytes.txt`, `analysis/samples/genuine_vlc_3.0.21/hashes.txt`, and static PE triage):

| File | Size (Bytes) | SHA-256 | MD5 | Signature & PE Profile | Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`libvlc.dll`** | `3,031,040` | `5073d174752669b60a5b01d5653ab2736eaf1a66776d399c74448399ac5fa7af` | `05a098ef80d3cf66e3b49b9d5b4540b7` | **UNSIGNED**; `ImageBase 0x10000000`, EP RVA `0x965a0`, 317 exports | Trojanized Rust loader/stealer proxy |
| **`w83THiByz.exe`** (`vlc.exe`) | `969,608` | `4cc729b554326ccc62205d46b95353dcb34cadf095b904e941814e902e0925b2` | `c5fab94939a8d8c82e33d09c5ce74255` | Signed (`VideoLAN` / DigiCert); `ImageBase 0x400000`, EP RVA `0x14c0` | Genuine VLC 3.0.21 GUI host |
| **`libvlcdatutosi.dll`** | `185,224` | `4fe0bcff85410fc17a37dd6d17a6557427c10991ee4f9014e1ccec7c1542a10c` | `1d518f4bc1510c9d363aa3d24582db75` | Signed (`VideoLAN` / DigiCert); `ImageBase 0x6a500000`, EP RVA `0x1400`, 316 exports | Genuine `libvlc.dll` 3.0.21 (forward target) |
| **`libvlccore.dll`** | `2,680,200` | `d55b519477ff7be1be5b1b7c6870d6313e3e3bebb7c9ece0ece5992322a33107` | `c2b035714796b7100c0a2c578519b8cc` | Signed (`VideoLAN` / DigiCert); `ImageBase 0x6a740000`, EP RVA `0x1400` | Genuine `libvlccore.dll` 3.0.21 |

- **Export-Forwarding Masquerade:** `libvlcdatutosi.dll` is the genuine `libvlc.dll` binary renamed. `libvlc.dll` forwards standard `libvlc_*` APIs to `libvlcdatutosi.<export>` (e.g., `RVA 0x2da24d libvlc_add_intf -> FORWARDER: libvlcdatutosi.libvlc_add_intf`) and validates `libvlcdatutosi.dll` via rolling-hash binding before use (`analysis/emu/deployment_sequence.md` §6; `analysis/emu/pool_manifest.json` stage3 note).
- **Genuine Trio Structural Notes (Static PE Triage):**
  - `w83THiByz.exe` (`OriginalFilename: vlc.exe`) has a 24-byte overlay at `0xe7000` preceding its DigiCert PKCS#7 certificate (`Offset=0xe7018`, `Size=23,408` B). Its `.rsrc` section (`VirtAddr 0xd6000`, `RawSize 76,288` B, entropy `7.296`) includes `RT_ICON / ID-3` (`Lang=1033`, RVA `0xd7048`, `Size=54,430` B, entropy `7.987`), matching the genuine VLC 3.0.21 resource layout (`hashes.txt`).
  - `libvlcdatutosi.dll` and `libvlccore.dll` each retain genuine VideoLAN DigiCert signatures (`Size=23,408` B) preceded by 248-byte overlays (`0x27800` and `0x288a00`, respectively).

## 10. Loader Chain (`libvlc.dll`)

### 10.1 Entry, Latch, and Environment Gate
- **CRT Entry & `DLL_PROCESS_ATTACH` Handoff:** PE EntryPoint is RVA `0x965a0` (`VA 0x100965a0`, `DllMainCRTStartup_12`; first 16 bytes `55 8b ec 83 7d 0c 01 75 05 e8 a2 03 00 00 ff 75`), which checks `fdwReason == 1` (`DLL_PROCESS_ATTACH`) and hands off execution to `fcn.10096430` (Cutter disassembly).
- **Trigger & Latch:** Trigger wrapper at `0x100542ee` with a once-latch at `0x102e2178` ensuring single execution per process (`analysis/emu/deployment_sequence.md` §1).
- **Environment Gate:** `0x10015e4a` plus host-context checks (host `vlc.exe`, current working directory, and username strings assembled from fragments) validate the execution context before activating the payload (`analysis/emu/deployment_sequence.md` §1).

### 10.2 Activation and Resolution Gates
- **Gate 1 (`0x1005a735`):** `cmp [esp+0x68], 0; je skip` — main activation selector (`analysis/emu/deployment_sequence.md` §2).
- **Gate 2 (`0x1005a979`):** Result slot check for `VirtualProtect` resolution (`analysis/emu/deployment_sequence.md` §4).
- **Gate 3 (`0x1005abe0`):** Result slot check for `LoadLibraryA` resolution (`analysis/emu/deployment_sequence.md` §4).

In the final emulated run (`analysis/emu/step3_emu37_evidence_run2.txt`), no `[GATE-FORCE]` or `[GATE2-FORCE]` occurred—the gates passed naturally. The run used `[GATE-A #1/#2]` (forcing match path and injecting `5,300` B plaintext), six `[RESOLVE-FIX]` stubs, two `[CHECK-FORCE] 0x403398de` (`env-check al=0x00 -> forced 1`), and `[PARITY-PATCH] not ecx -> neg ecx` without forcing state (`analysis/emu/step3_emu37_evidence_run2.txt`; `analysis/emu/agent_log.md` session `2026-12-13 08:35 UTC`).

### 10.3 Fragment Layer and `.rdata` Memory Protection Flip
- **Encoded Pool:** Resides at `VA 0x100ae888` (`RVA 0xAE888`), span `0x1b21d2`; 48 chunks concatenate to `0xaca00` bytes (`analysis/emu/pool_manifest.json`; `analysis/emu/deployment_sequence.md` §1).
- **`.rdata` Page Unlock (`NtProtectVirtualMemory`):** API trace captures record `NtProtectVirtualMemory` invoked on `ProcessHandle = 0xffffffff` (`GetCurrentProcess()`), `ModuleName = libvlc.dll`, `BaseAddress = 0x73da7000`, `NumberOfBytesProtected = 0x1000`, flipping `OldAccessProtection = PAGE_READONLY` to `NewAccessProtection = PAGE_READWRITE` (`StackPivoted = no`, `STATUS_SUCCESS`). Offset `+0xa7000` relative to module base `0x73d00000` lands directly on `libvlc.dll`'s `.rdata` section (`VirtAddr 0xa7000`), confirming in-place `.rdata` page unlocking.
- **String Getters:** ~336 getter sites decode fragments; offline enumeration decoded 537 of 602 sites, with the remaining 65 failing on nested pointer arguments whose nearest decoded siblings are API-name fragments (`analysis/emu/gap_iocs.json`; `analysis/emu/activity_inventory.md` §1).
- **Fragment Base (`0x10258208`):** Base of the gap fragment-source region (not a config container); referenced statically once (`lea` at `0x1005a742`), with zero runtime writes and `static == live` across all consumed regions (`analysis/emu/gap_iocs.json`; `analysis/emu/config_crypto.md` §6; `analysis/emu/work_items.md` §8). No network IOC exists in the fragment layer (`analysis/emu/gap_strings.txt`, `analysis/emu/gap_iocs.json`).

### 10.4 Resolver and Syscall Layer
- **Custom Export Resolver (`0x10088bcd`, mode word `0`):** Resolves `VirtualProtect`, `LoadLibraryA`, `GetProcAddress`, `GetModuleHandleW`, and the shared `Nt` helper; `Nt` stubs are validated at `0x100163f2` (`B8 <ssn> ... BA ... FF D2 C2/C3`) (`analysis/emu/deployment_sequence.md` §3).
- **Direct Syscalls:** Uses a Heaven's Gate transition (`push 0x33 / retf`) paired with `WOW32Reserved` (`fs:[0xC0] -> 0x7FFE0300`), routed by `ssn_of(name) = (len(name)*7 + 0x11) & 0xff` (`analysis/emu/deployment_sequence.md` §5c; `analysis/emu/activity_inventory.md` §1).

### 10.5 AES-256-GCM Configuration Envelope & AES-NI Key Expansion
- **Envelope Entry & Layout:** Entry `0x10080d20`; blob format `nonce(12) || tag(16) || ciphertext`; latch byte `0x102e17c4` (`analysis/emu/config_crypto.md` §1).
- **AES-NI Round-Key Expansion:** Static disassembly in Cutter identified hardware AES round-key expansion blocks (`aeskeygenassist` / `movdqa`) at `0x100843cd`–`0x10084420` inside `libvlc.dll`.
- **Verified AES-256 Key:** Runtime-populated key buffers `0x102e17a0` (bytes 0–15) and `0x102e17b0` (bytes 16–31):
  ```text
  d94a2ad215e42d7562c0b62faca8aae0025abd71887a0dd8630a15180cc66a68
  ```
  (`analysis/emu/config_crypto.md` §1-2; `analysis/blobs/aes_key_verified.json`).
- **Authenticated Blobs:** All four captured blobs (`5300` / `84` / `458` / `380` B) authenticate under `AESGCM(key).decrypt(nonce, ct + tag, None)` (`analysis/emu/config_crypto.md` §3; plaintexts in `analysis/blobs/blob_{A,B,C,D}_*_plain.bin`).
- **Layered Re-Encryption:** Decrypted plaintexts remain high-entropy/layered: blob A plaintext is `config_before.bin`, and the configuration is re-encrypted after consumption (`config_after.bin`, fresh nonce/tag) (`analysis/emu/config_crypto.md` §5).

### 10.6 Deserializer and Work Items
- **Deserializer Entry (`0x10081ee5`):** Operates on `{+0x00 capacity, +0x04 data_ptr, +0x08 length, +0x0c secondary_ptr}` pointing directly at authenticated plaintext buffers (`0x401c0460` = blob A, `0x401c7ad0` / `0x401c8390` = blob C, `0x401c8ff0` = blob B) (`analysis/emu/work_items.md` §2).
- **Varint/Type Stream Parse Loop:** Byte read (`0x1008220a`–`0x10082211`), transform (`0x10082218`–`0x1008221f`), arithmetic decode loops (`0x10082232`–`0x10082276` and `0x10082282`–`0x100822c8`), length classification (`0x100822ce`–`0x10082301`), and cursor advance (`0x1008231e`–`0x1008233d`) (`analysis/emu/work_items.md` §4).
- **Descriptor Layout (`0xC0` bytes, fields through `+0xb4`):** Pointer template holding heap pointers, pool base `0x100aa4c0`, worker thunks `0x1001efcf` / `0x1001efd4`, and two opaque dwords—containing no embedded strings, URLs, hosts, paths, or keys (`analysis/emu/work_items.md` §3, §5, §8).
- **Reproducible Call Count:** The historical `"24 x 0xC0"` figure came from append-mode dumps (`open(..., 'ab')` in `emu30.py:652`, `emu35.py:750`, `emu37.py:1241`). A clean single run executes **8 deserializer calls** (`arg1` sizes `0x30, 0x18, 0x18, 0x28, 0x30, 0x28, 0x28, 0x18`, totaling `352` bytes), yielding 2 `POST` structs and 2 worker hits (`analysis/emu/work_items.md` §8; `analysis/emu/step3_emu37_evidence_run2.txt`).

### 10.7 Manual-Map Injection
- **Target & Primitives:** Manually maps the stealer PE32 into the host carrier `vlc.exe` (`w83THiByz.exe`) via `NtAllocateVirtualMemory` -> write -> `VirtualProtect` / `NtProtectVirtualMemory` -> execute (`analysis/emu/deployment_sequence.md` §6; `analysis/emu/activity_inventory.md` §1).
- **Mapped Base:** **`0x4032e160`** inside `vlc.exe` (`analysis/emu/activity_inventory.md` §1).

---

## 11. Payload (decoded stealer body)

### 11.1 Pool Decode
- **Decoded Artifact:** `0xaca00` bytes (`707,072` B) decode into a 32-bit PE (SHA-256 `df9a5f17615a39dedfc4d596f7ac18e5ee100c94d71d8391e1e20c9ed9204992`), reducing entropy from `7.9997` to `6.1028` and passing `MZ`/`PE` validation (`analysis/emu/pool_manifest.json`). The raw body (`pool_decoded.bin`) is not published; `analysis/emu/pool_decoded_bytes.txt` is a hex dump with the PE header region zeroed.
- **Pipeline Stages:**
  1. Byte transform: `out[i] = ror8((raw[i] + 0x60) * 0xf3, 5)`
  2. Rolling-hash gate with captured verdict words `0x93b5f134` / `0x67af4957`
  3. Keystream PRNG (`A=0x65132393`, `B=0x6eca096b`, `C=0x6f936943`, `D=0xd28f49bc`, `E=0x8367dc5b`, `F=0x2f88e121`)
  4. 3-round byte transform with `(cl, ebx)` = `(6, 0xf8790903)`, `(4, 0x504f37e9)`, `(3, 0x9a1b1beb)` (`analysis/emu/pool_manifest.json`; `analysis/emu/pool_decoder.py`).
- **Payload String Tables:** The expanded inventory (Part V) decodes 361 helper strings. XOR tables: `0x5A` (browser-credential schema: `logins`, `SQLite format 3`, `BOUND`, `ENCRYPTED`, `"password":"`, `chrome-extension://`), effective `0x4D` (App-Bound pairs), `0xA7` (the complete BIP39 English wordlist, 2048 words), and `0x20` (Realtek audio decoy vocabulary) (`analysis/emu/config_findings.md` §2-3, `analysis/emu/browser_theft_findings.md`).

### 11.2 Per-Run Session Keys
- Key schedule `0x447c21` (hash `0x446717`, mixer `0x4470fe`) seeds from volatile `KUSER_SHARED_DATA` dword `[0x7ffe0330]` and writes per-run session keys at `0x4ca924..0x4ca930` (`analysis/emu/config_crypto.md` §7; `analysis/emu/agent_log.md` commit `4b0a90b`).
- Byte-exact transcription gate match (4/4 against `emu38`):
  ```text
  [0x4ca924]=0x2d323b43  [0x4ca928]=0xedd2a101
  [0x4ca92c]=0x00000001  [0x4ca930]=0x1b04dc66
  ```
  (`analysis/emu/agent_log.md`; `analysis/emu/payload_config_decrypt.py`).
- Derived slots `0x4ca984..0x4ca9b0` (`[0x4ca984]=0x4f0edec8 ... [0x4ca9b0]=0x2b112c1a`) are accessed only by `0x447bbc`–`0x44aa11` and `0x44b7xx`/`0x44b8xx` gadgets; no loop reads a key slot to decrypt a static blob (`analysis/emu/agent_log.md`).

### 11.3 Custom Worker Hash
- Loop `0x1001fb10`–`0x1001fce4`: table at `0x100ab8bc` shares `0/64` standard SHA-256 `K` dwords. The message schedule matches standard SHA-256 (`0x1001fb18`–`0x1001fb8f`), while each round adds `rol((t | 1) * C, t & 0xf) ^ KT[t]` (`0x1001fc0a`–`0x1001fc3d`), with per-message `C = [esp+0x18]` computed at `0x1001fa78`–`0x1001facc` (`analysis/emu/step3_hash_transcription.md` §2-4).
- Verified byte-exact in Unicorn (`W[0..63]` 64/64 match; round `t=0 -> t=1` 13/13 match). For captured `C = 0x3e3f2a7d`, the expression reproduces all 64 standard SHA-256 `K` constants (`analysis/emu/step3_hash_transcription.md` §6; `analysis/emu/step3_hash_validate.py`).

### 11.4 Anti-Analysis and Decoy Traps
- **Anti-VM / Anti-Debug:** PCI registry enumeration, `NtQuerySystemInformation`, firmware-table queries, `NtQueryInformationProcess`, thread-hide, hardware breakpoint (`Dr` registers) checks, timing trio, `C:\Zooec4` marker probe, `ntdll` SSN-stub integrity checks, and case-variant module probing (`analysis/emu/activity_inventory.md` §6).
- **Parity-Gated Decoy Traps:** The 128-bit PRNG at `0x403c0860` (runtime seed `9c8c1aec 6dac5a12 95633f2a 490f676c`) never advances naturally; parity checkers `0x4037c748` / `0x4037c847` gate all 15 call sites (even natural parity -> fail, no self-patch, no VEH). `int 0x29` instructions act as genuine fast-fails on decoy/error paths, terminating the emulated run at `0x4037bdf1` (`analysis/emu/deployment_sequence.md` §5b; `analysis/emu/task_a_state.md` Track 1; `analysis/emu/step3_emu37_evidence_run2.txt`).

---

## 12. C2 Assessment

### 12.1 Static Seed
- Across the expanded 361-string inventory, the domain-shaped strings are **`llm.irongatepfs.cc`**, **`audit.zenlinkrtu.cc`** (decoded into three separate globals) and **`typekit.net`**:
  - `llm.irongatepfs.cc`: `[blob 0x489c00; call 0x448f43; seed 0xec6bdaf7]`, helper `0x418060`, count `5`, max `19`, output written to `[0x4ca958]` (`analysis/emu/payload_iocs.json`; `analysis/emu/deployment_sequence.md` §5f).
  - `audit.zenlinkrtu.cc`: `0x433e64` (and `0x433e2d`, `0x433eba`), stored at `0x4c4b34/38/4c`; attributed to HTTPS base, HTTP fallback and `Host:` header (medium confidence).
  - `typekit.net`: `0x433d06`, stored at `0x4c4b30`; called from the `llm`/SSPI cluster via the host parser `0x433c7a`.
- No full URL was reconstructed and no string-concatenation site was proven (`analysis/emu/deployment_sequence.md` §5f; Part V).

### 12.2 HTTPS / SSPI Protocol Vocabulary
Decoded from the same string layer (`analysis/emu/payload_iocs.json`; `analysis/emu/deployment_sequence.md` §5f):

| Token | Blob VA | Call Site VA | Seed |
| :--- | :--- | :--- | :--- |
| `https` | `0x485594` | `0x433fc1` | `0xf027b22f` |
| `POST` | `0x470bd4` | `0x40de77` | `0x52ceb887` |
| `chunked` | `0x4708d4` | `0x40bdea` | `0x45b28fb1` |
| `Transfer-Encoding` | `0x470894` | `0x40bd83` | `0xf54d58fb` |
| `Content-Length` | `0x470854` | `0x40bd31` | `0xf825d2f9` |
| `Host` | `0x4709d4` | `0x40d47e` | `0x78160191` |
| `close` | `0x470b14` | `0x40ec8d` | `0x87e7d19b` |
| `Domain` | `0x471298` | `0x40f7f7` | `0x89490ca7` |

- **TLS / Schannel Supporting Strings:** `sspicli.dll` `[0x489cc0; 0x449034; 0x7853418f]`, `bcryptprimitives.dll` `[0x489c40; 0x448fbc; 0xe97740e3]`, `advapi32.dll` `[0x489c80; 0x448ff8; 0x5234f0f3]`, `secur32.dll` (`analysis/emu/activity_inventory.md` §5), and `Microsoft Unified Security Protocol Provider` decoded at `0x489d00` (`0x44913d`/`0x44915d` via `v = bswap32((D ^ 0x83e5eac4) + 0xbd28b11b)`).

### 12.3 Per-Run Keys & Runtime Delivery Conclusion
- Traffic keys (`0x4ca924..0x4ca9b0`) derive from volatile `KUSER_SHARED_DATA` `[0x7ffe0330]` and regenerate every execution (§11.2; `analysis/emu/config_crypto.md` §7).
- No C2 URL or campaign ID exists in any authenticated plaintext or memory dump (`analysis/emu/config_crypto.md` §5-6; `analysis/emu/work_items.md` §5). Either (a) the C2 URI is assembled at network time inside work-item workers from fragment sources, or (b) it is stored/delivered in the inner per-run-keyed layer (`analysis/emu/config_crypto.md` §6). All network I/O during emulation was black-holed (`PROGRESS.txt`; `analysis/emu/activity_inventory.md` §7).

---

## 13. Host Intel and Collection Targets

Entries from `analysis/emu/activity_inventory.md` §11 with provenance `[blob; call; seed]` from `analysis/emu/payload_iocs.json`:

### 13.1 Machine Identity
- `MachineGuid` key path `\Registry\Machine\SOFTWARE\Microsoft\Cryptography` `[0x471318; 0x40fa0a; 0x3f7b4d6b]` (the value name `MachineGuid` itself is absent from the string layer).
- Zero-GUID template `00000000-0000-0000-0000-000000000000` `[0x4713d8; 0x40fc1e; 0xa7531f67]`; token `Domain` `[0x471298; 0x40f7f7; 0x89490ca7]`.
- CPU-vendor path `\Registry\Machine\HARDWARE\DESCRIPTION\System\CentralProcessor\0` `[0x48d11c; 0x45dd8f; 0x4f0d314f]`; OS-version path `\Registry\Machine\SOFTWARE\Microsoft\Windows NT\CurrentVersion` `[0x489d40; 0x44b3b4; 0x74149ec7]`.
- Environment prefixes `TEMP=` `[0x47a2a0; 0x421b5d; 0x7d1e7e05]`, `USERNAME=` `[0x47a3e0; 0x424034; 0xe8c0c6df]`, `USERPROFILE=` `[0x48e510; 0x469140; 0x466cc6df]`.

### 13.2 Browsers, Extensions, and Application Tokens

| Artifact | Provenance `[blob; call; seed]` |
| :--- | :--- |
| `\Local State` | `[0x471700; 0x410f65; 0xc48d28b5]` |
| `\prefs.js` | `[0x479074; 0x41c6ba; 0x9ad14e93]` |
| `\storage\default` | `[0x4791b4; 0x41cce5; 0x9834260d]` |
| `Profile 2`, `Profile 3`, `Profile 6`, `Profile 8`, `Profile 16` | `[0x477f08; 0x416da8; 0xfdbcccef]`, `[0x477f48; 0x416dea; 0xe815c433]`, `[0x478008; 0x416eb0; 0x310e4535]`, `[0x478088; 0x416f34; 0xcb410db5]`, `[0x478288; 0x417137; 0x64300be1]` |
| `\Login Data` | `[0x48ca1c; 0x45cbff; 0x9f859113]` |
| `\Cookies` | `[0x48d260; 0x45e49f; 0xa83ea169]` |
| `\formhistory.sqlite` (2) | `[0x48cc1c; 0x45ce71; 0x194301f5]`, `[0x48cc5c; 0x45cef4; 0xb75640b1]` |
| `\moz-extension+++` | `[0x479274; 0x41ce3d; 0x5abfb01]` |
| `\idb` / `^userContextId=4294967295\idb` | `[0x4792b4; 0x41ce80; 0x84ce53d9]`, `[0x479234; 0x41cdc2; 0x77fa625]` |
| Cursor `state.vscdb` | `[0x48e4d0; 0x4690f4; 0x61ef81d7]` |
| `accessToken` | `[0x48e6d8; 0x469849; 0x27ba274f]` |
| `LOCK` (Chrome profile lock file, not a named mutex) | `[0x478608; 0x41820a; 0x38515f17]` |

### 13.3 File-Collection Extensions, UNC Enumeration, and Staging Names
- **34 Extension Tokens:** 30 bare extensions (`ocx scr mst bat psm1 vbs vbe obj pdb img vmdk wim cache swp log evtx mdmp webloc eot mp4 wmv ogg webm tiff raw nef less pyc ini cat`) plus `.lnk` `[0x47478c; 0x41501f; 0x9c4d1cb5]`, `.exe` `[0x47a4e0; 0x421ed4; 0xfc12d5fb]`, `.ps1` `[0x47a5a0; 0x421f5c; 0x8472fc33]`, and `*.exe` `[0x47a660; 0x4223b4; 0x4b5cdc03]`. Inclusion vs. exclusion direction per token is **`unknown`**.
- **UNC / NT Prefixes:** `\??\UNC\` `[0x478e34; 0x41be5e; 0x2152e751]` plus six `\??\` prefixes (`0x4746cc`, `0x4747cc`, `0x478708`, `0x478e74`, `0x47a6a0`, `0x48e550`).
- **Staging Names:** `g/screen/screen.bmp` `[0x47454c; 0x414857; 0xd41b8a93]`, `g/screen/screen.jpg` `[0x47450c; 0x415377; 0x668e319f]`, `tokens.txt` `[0x48e798; 0x469a76; 0xec5fefff]`, `\uuid.txt` `[0x4794f4; 0x41d397; 0xf24fb9a9]`.

---

## 14. Master Indicators of Compromise (IOCs)

| Category | Indicator | Source / Provenance |
| :--- | :--- | :--- |
| **File SHA-256** | `5073d174752669b60a5b01d5653ab2736eaf1a66776d399c74448399ac5fa7af` (`libvlc.dll`, trojanized) | `analysis/samples/drop_bytes/README.md` |
| **File SHA-256** | `4cc729b554326ccc62205d46b95353dcb34cadf095b904e941814e902e0925b2` (`w83THiByz.exe` / genuine `vlc.exe`) | `analysis/samples/genuine_vlc_3.0.21/hashes.txt` |
| **File SHA-256** | `4fe0bcff85410fc17a37dd6d17a6557427c10991ee4f9014e1ccec7c1542a10c` (`libvlcdatutosi.dll`, genuine) | `analysis/samples/genuine_vlc_3.0.21/hashes.txt` |
| **File SHA-256** | `d55b519477ff7be1be5b1b7c6870d6313e3e3bebb7c9ece0ece5992322a33107` (`libvlccore.dll`, genuine) | `analysis/samples/genuine_vlc_3.0.21/hashes.txt` |
| **Payload SHA-256** | `df9a5f17615a39dedfc4d596f7ac18e5ee100c94d71d8391e1e20c9ed9204992` (decoded stealer body, `707,072` B; published as a header-neutralized hex dump) | `analysis/emu/pool_manifest.json` |
| **Domain (Static Seed)** | `llm.irongatepfs.cc` | `[0x489c00; 0x448f43; 0xec6bdaf7]`, `payload_iocs.json` |
| **AES-256-GCM Key** | `d94a2ad215e42d7562c0b62faca8aae0025abd71887a0dd8630a15180cc66a68` | `config_crypto.md` §2, `blobs/aes_key_verified.json` |
| **Session Keys (Volatile)** | `0x2d323b43 0xedd2a101 0x00000001 0x1b04dc66` at `0x4ca924..0x4ca930` | `agent_log.md` (commit `4b0a90b`), `config_crypto.md` §7 |
| **PRNG Seed (Volatile)** | `9c8c1aec 6dac5a12 95633f2a 490f676c` at `0x403c0860` | `deployment_sequence.md` §5b, `task_a_state.md` Track 1 |
| **Filesystem Marker** | `C:\Zooec4` / `ZOOEC4` | `activity_inventory.md` §2 |
| **Code / Data VAs** | `0x100965a0` (`DllMainCRTStartup_12` -> `fcn.10096430`); `0x100843cd`–`0x10084420` (`aeskeygenassist`); `RVA 0xa7000` (`.rdata` unlock); `0x10258208` (fragment base); `0x100ab8bc` (custom `K` table); `0x102e17a0`/`0x102e17b0` (AES key buffers); `0x4ca958` (domain buffer); `0x403c0860` (PRNG state) | Cutter/trace triage; `gap_iocs.json`; `step3_hash_transcription.md`; `config_crypto.md`; `payload_iocs.json` |

*IOC Cautions:* `llm.irongatepfs.cc` is a static seed only (no full URL/IP/port recovered; zero network contact made). Session keys and PRNG seeds are per-run values. Stage 1 IOCs from the incident account (`emac-node10.inapi.click`, XOR key `81034149cd6f48c8821340204f92766e`, lure archive, and `%TEMP%\tmp-*` pattern) are cataloged separately in §6.

---

## 15. Detection Ideas

### 15.1 YARA Candidates (Untested)
1. **Custom Worker-Hash `K` Table (`0x100ab8bc`):**
   ```yara
   rule worker_hash_custom_K_table {
       strings:
           $kt = { E5 05 B5 7C 6B 10 49 0D 11 06 35 5F 18 20 5E 3C }
       condition:
           uint16(0) == 0x5A4D and $kt
   }
   ```
2. **Fragment Getter Prologue:** `89 C8 B9 <imm32> 31 F6` (`entry = signature - 2`) in 32-bit Rust-compiled PE binaries (`analysis/emu/decode_stealer_strings.py`).
3. **Algorithmic `fn50` Hash (`0x40338f50`):** `C0=0x20, K=0, STEP=1, LO/HI=0x41/0x5a, TERM=0, MASK=0x1f` (`analysis/emu/task_a_state.md`; `analysis/emu/fn50_py.py`).
4. **Weak Corroboration Only:** `Local\RustBacktraceMutex00000000` (generic Rust stdlib mutex string observed in run-2 heap dump).

### 15.2 Behavioral & Telemetry Detections
- A VLC process performing `NtProtectVirtualMemory` (`PAGE_READONLY` -> `PAGE_READWRITE`) on `.rdata` (`+0xa7000`), PCI registry enumeration, firmware-table queries, and `ntdll` SSN-stub integrity checks (`analysis/emu/activity_inventory.md` §10; session API trace).
- Presence of `libvlcdatutosi.dll` alongside an unsigned `libvlc.dll` forwarding exports to it (`analysis/emu/activity_inventory.md` §1; `analysis/emu/pool_manifest.json`).
- Chunked HTTPS `POST` requests containing a `Domain` header/token and rotating per-run session keys originating from a VLC process (`analysis/emu/deployment_sequence.md` §5f).

---

## 16. Attribution
Assessed, not proven by code-level signature: public threat-intelligence reporting links this Rust stealer cluster to **ACR / Amatera + MawaStealer** (`analysis/emu/activity_inventory.md` title; `analysis/REPORT.md` lines 218, 270, 414, 433, 491). Rust compilation of the payload is corroborated by embedded Rust runtime artifacts (`analysis/REPORT.md` line 465; `analysis/emu/config_findings.md`).

## 17. Unknowns (Part II)
- Live C2 endpoint, port, and URL path — **`unknown`** (static domain seed only).
- Campaign ID / build tag — **`unknown`** (`analysis/emu/payload_iocs.json`).
- Explicit target list — **`unknown`**.
- Inner configuration semantics and meaning of the two opaque descriptor dwords — **`unknown`** (`analysis/emu/work_items.md` §7).
- Root cause of historical `2,880`-byte append-mode `deser_in.bin` — **`unknown`** (`analysis/emu/work_items.md` §8).
- Whether the `MachineGuid` registry value itself (beyond its parent key path) is read — **`unknown`**.

---

# PART III — Cross-Sample Update and Final Assessment (2026-12-13)

Compares our sample against two externally published December 2026 incident reports (a Ren'Py-loader GTA VI repack campaign, 6 Dec 2026, and an F95zone Ren'Py/MSBuild incident report). External claims are labeled **`external report`** and are not independently verified here.

## 18. Cross-Sample Comparison

| Artifact / Capability | External Reports (Dec 2026) | Our Sample | Committed Evidence |
| :--- | :--- | :--- | :--- |
| **Stage 0 / Delivery Loader** | Ren'Py engine running hidden `script.rpyc` (both reports) | Matches Stage 0/1 incident account (`FM 27.1.1` `libwin.rpa`); committed artifacts cover the Stage 2 VLC bundle | Part I §2; `deployment_sequence.md` §1-6 |
| **Execution & Injection** | `forfiles.exe -> cmd.exe -> dropped.exe`; MSBuild fileless injection (report 2) | `forfiles.exe` in Stage 1 account; manual map into `vlc.exe` + Heaven's Gate syscalls in Stage 2/3; create-suspended `dllhost.exe` + APC injector in the payload | Part I §2; `activity_inventory.md` §1; `deployment_sequence.md` §5c; `AMATERA_TRIAGE_LOG.txt` STEP 14 |
| **Stealer Size / Disguise** | `707,072` B, `"RtkAudioService.exe"`, Realtek HD Audio (`77eba2c9...`) | **`707,072` B, identical disguise** (`df9a5f17...`) | `pool_manifest.json`; `config_findings.md` §1 |
| **`llm.irongatepfs[.]cc`** | Stealer command server | **Present** as the ONLY static domain | `payload_iocs.json` `[0x489c00; 0x448f43; 0xec6bdaf7]` |
| **`audit.zenlinkrtu[.]cc`** | Secondary stealer C2 | **Present** (decoded 2026-12-14) | helper sweep, `0x433e64`; three globals `0x4c4b34/38/4c` (Part V) |
| **`<MAC>.ipapi[.]click` / `pingcheck[.]click`** | Loader beacon / report 2 C2 | **Not found** in committed payload (cf. `emac-node10.inapi.click` in Part I §2) | Same sweep; no `ipapi` bytes |
| **64-bit Browser Module (`25,600` B) & `4.6.7-alpha1`** | Carried by stealer / version string | **Module not found** in `pool_decoded.bin`; version string **present** (`4.6.7-alpha1`, telemetry only) | §19 below; Part V |
| **Steam (`loginusers.vdf` / `local.vdf`)** | Targeted | **Present** (`loginusers.vdf`, `local.vdf`, `config\`, `AccountName`, `AppData\Local\Steam\`) | Steam cluster `0x44bb00-0x44cb00` (Part V) |
| **Firefox Stores** | `logins.json`, `key4.db`, `cert9.db`, `.ff_tmp` | `logins.json`, `key4.db`, `key3.db`, `cert9.db`, `cookies.sqlite`, `places.sqlite`, `formhistory.sqlite`, `profiles.ini`, `prefs.js`, `moz-extension+++`, `idb` **present** | expanded helper sweep (Part V) |
| **Chrome Stores & App-Bound Encryption** | `Login Data`, `Cookies`, `Local State`, profiles, `BOUND`/`ENCRYPTED` | **Present** (`Login Data`, `Cookies`, `Local State`, `BOUND`, `ENCRYPTED`, `IElevator`) | `payload_iocs.json`; `config_findings.md` §3 |
| **Cursor IDE & Screenshots** | `state.vscdb` + `accessToken`; screenshots | **Present** (`state.vscdb`, `accessToken`, `g/screen/screen.bmp\|jpg`) | `payload_iocs.json`; `activity_inventory.md` §11 |
| **Host Intel & PowerShell** | `MachineGuid`, domain, OS, CPU, PowerShell | Mostly **present** (`MachineGuid` path, `Domain`, OS/CPU paths, `.ps1`, `/qn /norestart`) | `activity_inventory.md` §11; `payload_iocs.json` |
| **Campaign Tags (`B_B908_...`)** | External config fields | **Not decoded** in our sample | `payload_iocs.json` |

*Interpretation:* Our sample matches external report 1 in payload size (`707,072` B), Realtek disguise, architecture, and primary C2 seed (`llm.irongatepfs.cc`). The earlier gaps were partly coverage limits: `audit.zenlinkrtu.cc` and the `4.6.7-alpha1` version string are now decoded (Part V). The 64-bit browser module remains not found, and campaign tags remain undecoded.

## 19. Hunt for the 64-Bit Browser Module
Exhaustive sweeps performed on `pool_decoded.bin` (`df9a5f17...`):
1. **Single-Byte XOR PE-Header Scan (`0x00`–`0xff`):** Only the main PE32 at offset `0` (key `0`, machine `0x14c`, 5 sections) exists; zero `PE32+` (`0x20b`) headers found.
2. **64 KB Window Entropy Map:** Maximum entropy `6.72`; no high-entropy encrypted `25 KB` sub-blob exists inside `pool_decoded.bin`.
3. **x64 Prologue Scoring (4 KB windows, raw & XOR `0x5A`/`0x4D`/`0x17`):** Best candidate (`0x4800`, XOR `0x5A`) fails disassembly after 4 instructions; `0x7cc00` is a lookup table of small bytes (`0x02`–`0x07`).
4. **Keyword Matrix:** Zero hits for `headless`, `steam`, `ff_tmp`, `zenlink`, or `4.6.7`.

**Result:** **`NOT FOUND`** in `pool_decoded.bin` (may reside in the inner per-run-keyed layer or be absent from this build).

*Note (Part V):* the `4.6.7-alpha1` version string itself **is** present in the decoded string layer (telemetry serializers), but it has no direct comparison or feature gate, and no 64-bit module was found. The raw keyword matrix above remains valid because these strings are lazily decrypted, not raw.

## 20. Complete Behavioural Sequence (Artifact-Backed)
1. **Delivery:** Four-file VLC bundle (`w83THiByz.exe` / `vlc.exe` + trojanized `libvlc.dll` + genuine `libvlcdatutosi.dll` & `libvlccore.dll`) dropped by Stage 1 (`analysis/samples/drop_bytes/README.md`, `activity_inventory.md` §1).
2. **Trigger & Gate:** `DllMainCRTStartup_12` (`0x100965a0`) -> `fcn.10096430` -> trigger `0x100542ee` -> once-latch `0x102e2178` -> environment gate `0x10015e4a` (`deployment_sequence.md` §1; Cutter disassembly).
3. **Resolver, Heaven's Gate & `.rdata` Unlock:** Gate 1 (`0x1005a735`) -> fragment assembly -> custom resolver `0x10088bcd` -> wow64 SSN validation `0x100163f2` -> Heaven's Gate syscalls (`fs:[0xC0] -> 0x7FFE0300`, SSN `(len(name)*7+0x11)&0xff`) and `NtProtectVirtualMemory` unlocking `.rdata` (`+0xa7000`, `PAGE_READONLY -> PAGE_READWRITE`) (`deployment_sequence.md` §2-5c; API trace).
4. **Pool Decode:** 48 chunks (`0xaca00` B) decoded via 5-stage pipeline into `707,072`-byte PE32 `pool_decoded.bin` (`pool_manifest.json`, `pool_decoder.py`).
5. **Manual Mapping:** Stealer body mapped into `vlc.exe` at `0x4032e160` (`activity_inventory.md` §1).
6. **AES-256-GCM Config & Work Items:** AES-NI key expansion (`0x100843cd`) and envelope decryptor (`0x10080d20`, key `d94a...66a68`) decrypt four blobs -> custom varint stream (`0x10081ee5`) -> `0xC0` work-item pointer templates (`config_crypto.md`, `work_items.md`).
7. **Workers & Decoy Exit:** Workers run custom SHA-256-like hashing (`0x1001fb10`) and anti-VM/anti-debug checks (`C:\Zooec4`), hitting the parity-gated decoy trap at `0x4037bdf1` in emulation (`deployment_sequence.md` §5b, `work_items.md` §5).
8. **Collection Targets:** Machine registry paths, Chromium/Firefox profiles and extensions, Cursor `state.vscdb`, screenshot paths, and `\??\UNC\` shares (`payload_iocs.json`, `activity_inventory.md` §11).
9. **C2 Preparation:** Static seed `llm.irongatepfs.cc` + chunked HTTPS `POST` vocabulary with per-run keys derived from `[0x7ffe0330]` (`deployment_sequence.md` §5f, `config_crypto.md` §7).
10. **Emulation Boundary:** Zero persistence writes, file drops, or live network calls occurred in the emulated path (`activity_inventory.md` §7, §9).

## 21. Family Assessment
- **Same Stealer Family as External Report 1 (Medium Confidence):** Matching `707,072`-byte payload size, identical `RtkAudioService.exe` / Realtek HD Audio disguise, shared `llm.irongatepfs.cc` C2 seed, and matching Rust runtime artifacts.
- **Specific Family Name (Low Confidence / Unproven):** Neither our artifacts nor the external report establish a code-level family signature; public threat-intel clustering points to ACR / Amatera + MawaStealer.

## 22. Infection Check and Response (Read-Only Triage)

```powershell
# 1. Search for trojanized libvlc.dll by SHA-256
Get-ChildItem 'C:\' -Filter libvlc.dll -Recurse -ErrorAction SilentlyContinue |
  Get-FileHash -Algorithm SHA256 |
  Where-Object Hash -eq '5073D174752669B60A5B01D5653AB2736EAF1A66776D399C74448399AC5FA7AF'

# 2. Check for companion bundle files (renamed VLC carrier & forward target)
Get-ChildItem 'C:\' -Include 'w83THiByz.exe','libvlcdatutosi.dll','libwin.rpa' -Recurse -ErrorAction SilentlyContinue

# 3. Inspect local DNS cache for the static C2 seed (do NOT resolve/contact externally)
Get-DnsClientCache | Where-Object Entry -match 'irongatepfs\.cc'
```

If a match is found, isolate the host, perform a full clean OS reinstall per §7, and rotate all browser, Steam, Discord, Cursor, and wallet credentials from an uninfected device.

## 23. Confidence and Remaining Unknowns
- **Confirmed:** Multi-stage loader chain, pool decode, `707,072`-byte PE32 payload, AES-256-GCM key and four blobs, varint type stream, string-layer collection targets, static C2 seeds `llm.irongatepfs.cc` / `audit.zenlinkrtu.cc` / `typekit.net`, per-run key schedule, decoy trap verdict, expanded 361-string inventory, embedded BIP39 wordlist and mnemonic assembly, Firefox `prefs.js` -> extension-IDB mapping, Chromium `Local State` packaged raw, ZIP staging and upload ring, 99-token exclusion list, Steam and Cursor token clusters, launcher mode dispatcher, and direct AFD socket networking (Part V).
- **Unknown:** Live C2 URL/port, campaign ID, explicit target list, inner config semantics, `0x3f` tag meaning, presence of the 64-bit browser module, exact `0x4cf000` slot/API names, primary/fallback roles of the C2 domains, inbound task deserialization, and exact family name.

---

# PART IV — Re-Analysis of the Loader Bytes (`recon4.bin`, 2026-12-13)

**Input:** `analysis/samples/drop_bytes/libvlc_exe_bytes.txt` rebuilt offline via `hexdump_rebuild.py` to `recon4.bin` (`3,031,040` B, SHA-256 `5073d174752669b60a5b01d5653ab2736eaf1a66776d399c74448399ac5fa7af`). Zero execution.

## 24. Structural Facts

| Property | Value |
| :--- | :--- |
| **Sections** | `.text` `0x10001000`/`0xa5a3f` (raw `0xa5c00`), `.rdata` `0x100a7000`/`0x23930f` (raw `0x239400`), `.data` `0x102e1000`/`0x18dc` (raw `0x1200`), `.rsrc` `0x102e3000`/`0x3a4` (raw `0x400`), `.reloc` `0x102e4000`/`0x3498` (raw `0x3600`) |
| **Overlay** | None (`max raw end = file size = 0x2e4000`) |
| **Security Directory** | **`0 / 0` — the loader is unsigned** (no Authenticode certificate table) |
| **Export Directory** | RVA `0x2d95a0`, size `0x6498` (`317` exports forwarding to `libvlcdatutosi.dll`) |
| **Import Directory** | RVA `0x2dfa38`, size `0x50` — `kernel32.dll` (88), `ntdll.dll` (2), `libvlcdatutosi.dll` (1); `91` total imports |
| **Resource Directory** | RVA `0x2e3000`, size `0x3a4` — valid UTF-16 VLC 3.0.21 metadata (`VideoLAN`, `VLC media player`, `3,0,21,0`, `Copyright 1996-2024 VideoLAN and VLC Authors`) |
| **Debug / IAT / TLS** | Debug RVA `0x2d8c18` (`0x1c` B); IAT RVA `0x2e4000` (`0x3498` B); TLS directory absent (no TLS callbacks) |
| **Entropy** | 64 KB sliding windows `3.57`–`7.36`; no additional encrypted blob outside the `0xaca00` pool |

## 25. Hidden-Artifact and XOR Sweep
- **Single-Byte XOR Sweep (`0x00`–`0xff`):** Top keys (`0x55`, `0x5c`, `0x5a`, `0x49`, `0x59`, `0x40`, `0x50`, `0x4a`) score within `0.5%` of each other and yield only noise/repetitive runs; no secondary XOR layer exists in `recon4.bin` (the `0x5A`/`0x4D` string tables belong to `pool_decoded.bin`, not the loader).
- **Magic-Signature Sweep:** 59 `gzip` headers occur by chance (`zlib` rejects all 59); zero valid ZIP, 7z, RAR, CAB, MSI/OLE, PDF, SQLite, PNG, or JPEG streams exist.
- **UTF-16 Module References:** Image contains UTF-16 strings for `mscoree.dll` and `api-ms-win-core-*` API sets (`api-ms-win-core-file-l1-2-4`, `api-ms-win-core-localization-l1-2-1`) as referenced data rather than IAT entries.
- **Section Slack:** `.text` (`449` B), `.rdata` (`241` B), and `.reloc` (`360` B) slack are zero-filled; `.rsrc` (`92` B) contains only `PADDINGXXPADDING...`.
- **Certificate Directory Decoy Correction:** An earlier parser misread the optional-header size as a security directory offset and reported a false certificate at file offset `0x100000` (which is ordinary encoded pool data). With the true PE data-directory offset, the security directory is `0 / 0`.

## 26. Complete Function Mapping
Automated function-level classification across both binaries:
- `analysis/emu/loader_functions.md` — `4,978` functions (`17` explained, `2` thunks, `4,959` unexplained, `556` referencing sensitive APIs).
- `analysis/emu/payload_functions.md` — `5,387` functions (`1` explained, `220` thunks, `5,166` unexplained).
*(Record-complete automated census from `census.json`; `UNEXPLAINED` indicates unannotated functions rather than a malicious verdict.)*

## 27. Summary of Re-Analysis Impact
- **Confirmed:** `libvlc.dll` is unsigned, embeds genuine VLC 3.0.21 `.rsrc` version metadata, binds its imports/forwards to `libvlcdatutosi.dll`, and contains no hidden archives, slack payloads, or secondary XOR layers beyond the already-decoded `0xaca00` pool.
- **Unchanged Unknowns:** Live C2 URL/port, campaign ID, explicit target list, inner configuration semantics, and presence of the 64-bit browser module.

# PART V — 2026-12-14 Re-Analysis Update (Artifact-Verified)

## 28. Coverage expansion and method
- The four drop binaries and `pool_decoded.bin` were restored locally from the committed hex dumps (sha256 verified; not committed).
- The decoded string inventory was expanded from 153 to 361 by enumerating every lazy-accessor and emulating its helper in Unicorn.
- XOR census: only two large encoded tables exist - `0xA7` BIP39 (`0x474900-0x477c00`) and `0x20` Realtek decoy vocabulary (`0x488200-0x489a00`).

## 29. Seed and mnemonic theft
- The complete BIP39 English wordlist (2048 words) is embedded XOR-`0xA7` at `0x4748cc`, decoded at `0x415c59` into `[0x4b05a0]`; a word-offset table at `0x471c0c` is used to assemble mnemonics of up to 24 words.
- Validation is dictionary membership plus a 12-24 word count; no BIP39 checksum step was found.
- Staging trio: `g/extension/seeds` (line bucket), `g/extension/seeds_unverified` (mnemonic word bucket, gated by a non-empty word sequence), `g/extension/passwords` (separate line bucket); the archive is uploaded only if a bucket is non-empty.

## 30. Browser, extension and application data
- **Firefox:** `prefs.js` is parsed for `extensions.webextensions.uuids`, then `storage\default\moz-extension+++<uuid>^userContextId=...\idb` is enumerated and staged whole. `logins.json`, `key4.db`, `key3.db`, `cert9.db`, `cookies.sqlite`, `places.sqlite`, `formhistory.sqlite` and `profiles.ini` are collected uniformly by `0x4304e4`. Profile names `Default` / `Profile 1..20` belong to **Chromium**, not Firefox (correction).
- **Chromium:** `Login Data` (+ For Account), `Web Data`, `History`, `Cookies` / `Network\Cookies` (+ `-wal`/`-shm`/`-journal`) and `Local State`. `encrypted_key` is packaged still encrypted as `localstate.key`; no on-host decryption is evidenced and the `APP_BOUND_ENCRYPTED_KEY` table is unreferenced.
- Extension stores are copied wholesale: `IndexedDB\chrome-extension_*`, `Local Storage\leveldb`, `Sync Extension Settings`, `Ext`.
- Browser product names are runtime-supplied by config; no vendor string exists in the image.
- **Cursor:** the `state.vscdb` `ItemTable` is walked by a real SQLite b-tree reader; `accessToken` and `refreshToken` are staged to `tokens.txt`.
- **Steam:** `InstallPath` registry lookup, `loginusers.vdf`, `local.vdf`, `config`, `crypt32.dll` loaded; staging `o/41/tokens.txt`.

## 31. Staging and exfiltration
- In-memory ZIP builder: `0x454d50` emits `PK\x03\x04`, `0x4550b8` the central directory.
- The 99-token extension list is an **exclude** list applied case-insensitively by the NT directory walker `0x411794`.
- `\??\UNC\` only normalizes `.lnk` targets (`IShellLinkW` / `IPersistFile` confirmed); no share discovery exists.
- Upload ring: `0x400` x `0xc` entries at `0x4c4cf0`, producer counter `0x4c4cec`; the ring consumer signals with `NtSetEvent` (`0x45136a`) and the actual AFD transmission is done by the one-shot worker `0x43af80` (spawned via `NtCreateThreadEx`, issuing `NtDeviceIoControlFile` `0x451772` with `IOCTL_AFD_SEND`).
- Networking is raw AFD: `\Device\Afd\Endpoint` is opened with `NtCreateFile`; worker threads are created with `NtCreateThreadEx` (`0x43af80`) and `RtlCreateUserThread` (`0x44d218`); no `ws2_32`.

## 32. Launchers and command execution
- Dispatcher `0x4209a0` switches on the first character of a string: `'1'` direct run, `'2'` `conhost.exe --headless`, `'3'` `SysWOW64\rundll32.exe <dll>,#1`, `'4'` PowerShell, `'6'` `System32\msiexec.exe /i <msi> /qn /norestart`.
- `--headless` is **not** Chrome/Edge: no `chrome.exe`, `msedge.exe`, `--user-data-dir`, `--remote-debugging-port` or `devtools` strings exist.
- PowerShell supports `-File <script>` and `-Command` (base64 stdin -> `[scriptblock]::Create`); process/thread creation goes through runtime-resolved native slots.
- The task executor `0x422xxx` reads files, spawns processes and calls the dispatcher with dynamic modes; whether its data comes from C2 or work items is unresolved.
- A create-suspended + APC injector (`0x420630`, caller `0x421c4a`) resolves `GetSystemWow64DirectoryA`/`CreateProcessA`, spawns `SysWOW64\dllhost.exe` suspended (`CREATE_SUSPENDED`), creates an anonymous RWX section, copies the payload blob into it (`0x1000001`-`0x10000000` size gate), maps it into dllhost as `PAGE_EXECUTE_READ`, queues an APC on its main thread and resumes it (`NtQueueApcThread` -> `NtResumeThread`; `NtTerminateProcess` on failure). `NtOpenProcess` is used at five sites, including `PROCESS_DUP_HANDLE` + `NtDuplicateObject`; `NtSetContextThread` is self-thread Dr-register anti-debug, not remote-thread manipulation (`analysis/AMATERA_TRIAGE_LOG.txt` STEP 14).

## 33. Corrections to earlier conclusions
- `0x416c00-0x417d00` is Chromium profile/extension enumeration, not Firefox.
- The work-item worker bodies contain no byte stores and no fragment-base references; they are custom big-integer crypto kernels. The claim that strings are assembled lazily inside the workers is not supported.
- The AES config-key derivation chain (`0x10078490` / `0x10078587` / `0x10076e4f` / `0x10076612`) contains no KUSER_SHARED_DATA reference; "key changes with KSH" is unsupported for this path (the payload traffic-key schedule `0x447c20` is a separate mechanism).
- `APP_BOUND_ENCRYPTED_KEY` in `.rdata` is unreferenced.
- `4.6.7-alpha1` is telemetry-only (no comparison), and no 64-bit module was found.

## 34. Remaining unknowns
Live C2 URL/port, campaign ID, target list, inner config semantics, `0x3f` tag meaning, exact `0x4cf000` slot names, primary/fallback/exfil roles of the domains, inbound task deserialization, 64-bit module presence, and family name.

## 35. Native wrapper identities and C2 worker entries (2026-12-14)

The `0x451xxx` stubs are Hell's Gate wrappers (`eax = [ssn] ^ [mask]; jmp [door]`), with the SSN read from ntdll stub bytes (`0x404ec6` validates `0xB8` and reads `[stub+1]/[stub+2]`). Each wrapper block calls a different monomorphized copy of the export-name hash, so each copy was used as its own Unicorn oracle; 49 of 56 SSN slots were named.

| stub | identity | ret imm16 |
|---|---|---|
| `0x451228` | `NtQuerySystemTime` | 4 |
| `0x451259` | `NtDelayExecution` | 8 |
| `0x45134d` | `NtResumeThread` | 8 |
| `0x45136a` | `NtSetEvent` | 8 |
| `0x451401` | `NtWaitForSingleObject` | 0xc |
| `0x451630` | `NtCreateEvent` | 0x14 |
| `0x45175a` | `NtReadFile` | 0x24 |
| `0x4517a9` | `NtCreateFile` | 0x2c |
| `0x4517dc` | `NtCreateThreadEx` | 0x2c |
| `0x451210` | unresolved (likely `NtClose`) | 4 |
| `0x451772` | unresolved (10 args) | 0x28 |

Every resolved cleanup value matches the real prototype's argument count.

**Corrections to earlier readings:**
- `0x43b2ab` is **not** an AFD connect. It calls `NtCreateThreadEx` (11 args, `ret 0x2c`) with `StartRoutine = 0x43af80`, `Argument = edi` (the 0x54-byte context), `ProcessHandle = -1`, `DesiredAccess = 0x1fffff`. The `\Device\Afd\Endpoint` open at `0x43b133` is a genuine `NtCreateFile`.
- Two C2 worker entry points are known: **`0x43af80`** (spawned via `NtCreateThreadEx`, one-shot AFD I/O helper) and **`0x44d218`** (spawned via `RtlCreateUserThread`; channel-B ring consumer that packs entries into a ZIP and uploads it).
- Request plaintext has been captured (2026-12-14): the DoH lookup and the C2 check-in - see §36. The remaining unnamed SSN slots need runtime table state or the exact target ntdll build.

--------
agents: Ornith 1.5 35b a3b/glm 5.3 flash/qwen 4/SubQ Savant 1.4
tools: unicorn/capstone/github

## 36. C2 request capture and dispatch mapping (2026-12-14, offline Unicorn)

Full detail: `analysis/emu/P1_STATUS.md`, `P2_STATUS.md`, `P2_OBJECTIVES.md`
and `DEFENSE.md`. Artifacts self-identify their `config` / `fictions_active`.

### Captured request plaintext

| request | bytes | source |
|---|---|---|
| `POST /dns-query HTTP/1.1` + `Host: dns.google` + `Accept/Content-Type: application/dns-message` + A/IN question | 175 | `c2_request_capture.json` |
| `GET / HTTP/1.1` + `Host: audit.zenlinkrtu.cc` + `Connection: close` | 64 | `c2_request_capture_forced.json` |

The DoH leg is genuine DoH (`/dns-query`, `application/dns-message`), not
merely domain fronting. The domain values are **primed input**, not decoded by
the payload: `PRIME_DOMAIN=control.invalid` moved both the QNAME and the C2
`Host` (control artifact committed). Correct wording: *mechanism confirmed,
domain carried forward as primed input*.

### Resolver endpoints

The DoH peer is reached by direct IP, not by the OS resolver. Captured
`AFD_CONNECT` sockaddr (`+0xc`): `8.8.8.8`, `8.8.4.4` (`Host: dns.google`) and
`1.1.1.1`, `1.0.0.1` (`Host: cloudflare-dns.com`). The connect function is
`0x43b46e` (issues `BIND 0x12003` / `CONNECT 0x12007` through `0x43b1a6`); the
dotted-quad string is copied into the context by `0x40ad36` and parsed by the
`inet_addr`-like `0x43b154`. The literals are not stored as plain bytes - they
are decoded at runtime by `0x40201a` into the bump pool
(`resolver_literal_decoder.json`). The captured port is a harness artifact.

### Inbound response handling

- `0x40b766` decrypts via Schannel, copies the plaintext to a new buffer and
  returns it. Parser `0x40b91e` finds `\r\n\r\n`, parses the status line and
  header block (`0x40c80a`), and stores the body at `[ctx+0x6c]`/`[ctx+0x70]`.
- The body is scanned by `0x434338`, which extracts the region between the
  delimiters `r.]` and `)0(`; it is base64-decoded by `0x464dd0` and handed to
  `0x4639bb` - which **wipes and frees** it. The decoded bytes are never read
  by payload code, so this framing is an extractor, not the tasking channel
  (`p3_command_dispatch.json`; command-ID variants all behave identically).
- No application-layer encryption with the session keys `0x4ca924..` was
  observed on this path.

### Channel B is an outbound packer

Ring of 8 dword entries at `0x4caa54` (head `0x4caa4c`, tail `0x4caa50`,
socket `0x4caa44`, destination `0x4caae8`). Consumer `0x44d42d` stages a ring
entry into an in-memory ZIP (`0x454d50`), finalizes it (`0x4550b8`) and calls
the upload sink `0x43bd6f(dst=[0x4caae8], zip)`. It is exfiltration packaging,
not inbound extraction. Executing it further needs the payload's runtime
function tables (`[0x4cafcc]=2` init-once gate, then `[0x4c4838]` resolves to a
valid pointer) - the same wall as the task dispatcher.

### Task dispatch

`0x4209a0` is called only from the `0x422xxx` executor cluster (which in turn
is entered from `0x420xxx` launcher helpers). Those are reachable from
`0x41fcxx`, `0x4399b6`, `0x43cacd`, `0x448d6d`, `0x44d5e2` (channel-B region),
`0x457ad1`-`0x457ca4`, `0x45d5c9` and `0x46312d` - none of them on the response
path emulated so far. The live inbound task source remains **unknown**.

### Harness corrections made today

- `_fake_mod` did not pop its return address (4-byte stack leak per call).
- Inline-worker frames are reused; the trampoline had run past its stack region.
- `DecryptMessage` must rewrite the `SecBuffer` length; the synthetic record is
  padded so the plaintext never exceeds the ciphertext.
- Synthetic server flights are matched by sent record kind, not send count.
- Per-variant probes run in fresh subprocesses; in-process reuse was shown to
  be state-dependent and misleading.

## 37. Inbound tasking - static verdict (2026-12-15)

The inbound protocol was documented from disassembly only, with no new runs:
`analysis/emu/P2_STATUS.md` (section "Static inbound-tasking map") and
`analysis/emu/tasking_map.json`. Summary:

- Dispatcher `0x40d800` switches on a **call-site** mode byte (0-8), not on
  response content; mode 0 reads the once-cache `[0x4ab31c]` and enters the VM
  `0x40f4bd`.
- Launcher `0x4209a0` routes command bytes: `'1'` process executor
  (`0x420f90`), `'2'` conhost/headless, `'3'` lazy command string, `'4'`
  PowerShell `-File` (`0x46c307`), `'5'` **unhandled**, `'6'` lazy command
  string.
- The `r.]<base64>)0(` response channel is wipe-only for >= 0x10 bytes; the
  `< 0x10` path is strlen + IPv4 syntax validation (candidate IP rotation, no
  live consumer shown).

**Verdict:** the inbound tasking protocol is documented statically at the
dispatch/launcher level; the VM record grammar and executor route table remain
unknown. Dynamic confirmation is unreachable in the emulator - the decoy maze
fires before payload runtime init (all runtime slots are zero in the c2sim7
heap dump) - and a real-run snapshot is not pursued (no sample execution as a
process).
