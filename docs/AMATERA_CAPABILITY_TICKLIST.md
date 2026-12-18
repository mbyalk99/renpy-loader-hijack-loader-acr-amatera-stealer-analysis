# Amatera capability tick-list — research vs. this sample

**Date:** 2026-12-16  
**Scope:** `exe-bytes` repository and its 707,072-byte PE32 payload (SHA-256 `df9a5f17615a39dedfc4d596f7ac18e5ee100c94d71d8391e1e20c9ed9204992`).  
**Method:** static PE/disassembly analysis, offline hash/descriptor reconstruction, and comparison to public reporting. **No sample was executed as a process and no live network was used.**  
**Backbone:** `analysis/emu/capability_inventory.json` (49 entries). This pass upgrades `P-screens` from *partial* to *confirmed*; the resulting count is **42 confirmed, 4 partial, 2 unknown, 1 confirmed-none**.

## Sources and applicability

| Source | Build / date | How it is used here |
| :--- | :--- | :--- |
| eSentire TRU, Amatera 4.0.2 beta | 2026-05-14 | Primary feature checklist. C++ x86 build with XTEA, RecycledGate/FreshyCalls, ECDH/ChaCha20, geofencing, 65 browsers, 165 extensions, 137 wallets, Discord/Signal, Downloads grabber. **Different build from this Rust payload.** |
| Proofpoint, Amatera / ACR | 2025-06-16 | Family/attribution context: rebranded ACR, C++ MaaS stealer, NTSockets C2, direct WoW64 syscalls, no Steam/Telegram dead drops. |
| Gen Digital, Amatera 4.3.3-alpha1 / WordlistLoader | 2026-08-18 | Newer-build context: control-flow flattening, splitmix64 strings, multiply-rotate-XOR API hashing, WoW64 hardening, x64 Heaven's Gate, ABE bypass, WordlistLoader chain. |
| Aviatrix, Amatera 2026 | 2026 | High-level trend summary: browser credentials/cookies/autofill, wallets, credit cards, messaging tokens, encrypted C2. Not sample-specific. |
| Repo baseline | 2026-12-15/16 | `README.md` Parts I–V, `CAPABILITY_REPORT.md`, `analysis/emu/capability_inventory.json` and the static analysis artifacts. |

**Status legend**

| Mark | Meaning |
| :--- | :--- |
| ✅ | Confirmed in this sample (present in code/artifacts). |
| ◐ | Partial: mechanism mapped, but a detail, trigger, direction, or source is unresolved. |
| ❌ | Not evidenced in this sample. |
| ➖ | Out-of-variant / different build, delivery chain, or language; not attributable without local evidence. |
| ❓ | Unknown: the repo explicitly leaves it open. |
| ⛔ | Confirmed none (absence is itself the finding). |

**Important:** `confirmed` means *present in the artifact*, not *observed on a victim host*. The live binaries are not committed; the payload image was reconstructed from the committed hex dump/pool artifacts.

---

## 1. Coverage at a glance

| Stage | ✅ Confirmed | ◐ Partial | ❓ Unknown | ⛔ Confirmed-none | Total |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Dropper | 7 | 0 | 0 | 0 | 7 |
| Loader | 13 | 0 | 0 | 0 | 13 |
| Payload | 19 | 3 | 1 | 0 | 23 |
| C2 | 3 | 1 | 0 | 0 | 4 |
| Host | 0 | 0 | 1 | 1 | 2 |
| **Total** | **42** | **4** | **2** | **1** | **49** |

The four remaining partials are `P-files` (file-grabber direction), `P-upload` (upload request format), `P-taskexec` (executor input provenance), and `C-seeds` (primary/fallback C2 roles). The two unknowns are `P-inbound` (inbound tasking) and `M-inject` (cross-process injection). `M-persist` is confirmed-none.

**Negative-finding register:** the same JSON now has a separate 15-entry `not_evidenced` array (IDs `N-*`) covering ABE decryption, clipboard, wallet apps, Discord/Telegram dedicated theft, keylogger, webcam/mic, UAC/privesc, reverse shell, ransomware, LSASS/SAM dumping, process hollowing, the 64-bit browser module, share discovery, BIP39 checksum validation, and headless Chrome/Edge execution. It is **not** counted in the 49-entry backbone. A 170-item evidence checklist covering the broader browser, credential, host, persistence and investigation categories is in `AMATERA_COVERAGE_CHECKLIST.txt` (67 evidenced, 29 partial, 73 not evidenced, 1 unknown).

---

## 2. Master tick-list (49 inventory entries)

### 2.1 Dropper

| ID | Capability | Status | Research alignment / notes |
| :--- | :--- | :---: | :--- |
| `S1-config-decode` | Hidden Ren'Py config (Base64 + rolling XOR) | ✅ | Delivery-specific; not in Amatera vendor reports. |
| `S1-anti-vm-bios` | BIOS `SystemManufacturer`/`SystemProductName` anti-VM | ✅ | Vendor reports describe anti-VM/anti-sandbox generally; this exact check is delivery-specific. |
| `S1-beacon` | MAC-address telemetry HTTP GET (`emac-node10.inapi.click`) | ✅ | Delivery-specific stage-1 beacon. |
| `S1-unpack` | In-memory VLC bundle unpack to `%TEMP%\tmp-<5>-<12>` | ✅ | eSentire's chain is ClickFix/HTA/PowerShell; this delivery is out-of-variant. |
| `S1-motw` | Strip Mark-of-the-Web (`:Zone.Identifier`, `ZoneId=0`) | ✅ | Defense evasion; not itemized in vendor summaries. |
| `S1-detach` | Detached launch via `forfiles.exe` | ✅ | Delivery-specific. |
| `S1-hmac` | HMAC time-slot password gate for `.bat`/`.cmd` | ✅ | Delivery-specific. |

### 2.2 Loader

| ID | Capability | Status | Research alignment / notes |
| :--- | :--- | :---: | :--- |
| `L-forward` | 317 `libvlc_*` export-forwarding proxy to genuine DLL | ✅ | Proofpoint/eSentire describe Amatera side-loading/reflective loading in other chains; this VLC proxy is sample-specific. |
| `L-trigger` | DllMain trigger `0x100542ee` with once-latch `0x102e2178` | ✅ | Sample-specific. |
| `L-envgate` | Environment gate (host `vlc.exe`, CWD, username fragments) | ✅ | Sample-specific. |
| `L-gates` | Activation gates `0x1005a735` / `0x1005a979` / `0x1005abe0` | ✅ | Sample-specific. |
| `L-fragments` | Lazy fragment string layer (~336 getter sites; 537/602 decoded) | ✅ | Analogous to eSentire's cached XTEA string wrappers, but a different scheme. |
| `L-resolver` | Custom export resolver `0x10088bcd` | ✅ | Analogous to Amatera API hashing; the hash and resolver differ. |
| `L-heavensgate` | Heaven's Gate direct syscalls via `fs:[0xC0]` with ntdll SSN-stub validation | ✅ | Gen Digital describes x64 Heaven's Gate trampolines in 4.3.3-alpha1; capability overlap, different build. |
| `L-rdata-unlock` | Self-modify `.rdata` (`NtProtectVirtualMemory` RW at `+0xa7000`) | ✅ | Not itemized in vendor summaries. |
| `L-aes-config` | AES-256-GCM config envelope (4 authenticated blobs) | ✅ | eSentire 4.0.2 uses ECDH/ChaCha20 for C2 and a base64+XOR config; different crypto stack. |
| `L-reencrypt` | Config re-encrypted after consumption (fresh nonce/tag) | ✅ | Sample-specific. |
| `L-deser` | Custom varint/type-stream deserializer → `0xC0`-byte work items | ✅ | Sample-specific. |
| `L-manualmap` | Manual-map the stealer PE32 into `vlc.exe` (`0x4032e160`) | ✅ | eSentire's reflective loader is analogous; implementation differs. |
| `L-antireplacement` | Payload decode bound to genuine `libvlcdatutosi` descriptors | ✅ | Sample-specific anti-replacement binding. |

### 2.3 Payload

| ID | Capability | Status | Research alignment / notes |
| :--- | :--- | :---: | :--- |
| `P-pool` | 5-stage pool decode (48 chunks, `0xaca00` B) to 707,072-byte PE32 | ✅ | Sample-specific packaging. |
| `P-sessionkeys` | Per-run session keys from `KUSER_SHARED_DATA [0x7ffe0330]` | ✅ | Sample-specific key schedule. |
| `P-workerhash` | Custom SHA-256-like worker hash with per-message constant | ✅ | Not in vendor reports. |
| `P-antivm` | Anti-VM/anti-debug: PCI enum, firmware tables, `NtQuerySystemInformation`, `NtQueryInformationProcess`, thread hide, Dr registers, timing, `C:\Zooec4`, SSN-stub integrity, case-variant module probing | ✅ | Overlaps eSentire's anti-debug themes (NtQueryInformationProcess, ThreadHideFromDebugger, Dr registers). The exact 4.0.2 routines and geofences are not matched. |
| `P-decoys` | Parity-gated decoy traps with `int 0x29`/`int3` fast-fails | ✅ | No direct vendor equivalent; distinct from control-flow flattening. |
| `P-strings` | 361-string inventory; XOR tables `0x5A`, `0x4D`, `0xA7`, `0x20` | ✅ | eSentire XTEA and Gen Digital splitmix64 string ciphers are different. |
| `P-bip39` | BIP39 wordlist + mnemonic assembly; `seeds`/`seeds_unverified`/`passwords` staging | ✅ | Matches the wallet-seed theft theme in eSentire/Aviatrix. |
| `P-chromium` | Chromium theft: Login Data, Web Data, History, Cookies(+sidecars), Local State, profiles, extension stores | ✅ | Matches core browser credential/cookie theft. eSentire's 65-browser expansion is not matched. |
| `P-firefox` | Firefox theft: `logins.json`, `key3/4.db`, `cert9.db`, cookies/places/formhistory, profiles.ini, prefs.js → extension UUIDs → IndexedDB | ✅ | Matches core Firefox theft. |
| `P-cursor` | Cursor `state.vscdb` ItemTable → `accessToken`/`refreshToken` → `tokens.txt` | ✅ | Sample-specific; not in vendor summaries. |
| `P-steam` | Steam collection: InstallPath registry, `loginusers.vdf`, `local.vdf`, `config` | ✅ | Proofpoint's "no longer Steam dead drops" is about exfil infrastructure, not collection. This sample still collects Steam. |
| `P-files` | Recursive file grabber (34 extension tokens) + 99-token exclusion list | ◐ | Generic recursive grabber confirmed. eSentire's Downloads-specific ~80-pattern grabber (`*seed*`, `*mnemonic*`, `*.kdbx`, etc.) is **not** matched; inclusion/exclusion direction per token remains partial. |
| `P-unc` | `\??\UNC\` path normalization for `.lnk` targets (`IShellLinkW`/`IPersistFile`); no share discovery | ✅ | Not itemized in vendor summaries. |
| `P-screens` | Screenshot capture: full-screen GDI `BitBlt` + GDI+ JPEG/BMP, staged as `g/screen/screen.bmp` / `g/screen/screen.jpg` | ✅ | **Upgraded this pass.** Full API chain resolved (see §4). The 4.0.2 article does not provide a screenshot section; the capability is confirmed locally. Invocation path remains unresolved. |
| `P-zip` | In-memory ZIP builder (`0x454d50` add, `0x4550b8` finalize) | ✅ | Matches the exfil-packaging theme. |
| `P-afd` | Raw AFD sockets (`\Device\Afd\Endpoint` via `NtCreateFile`), no `ws2_32` | ✅ | Matches Proofpoint's NTSockets description. |
| `P-doh` | DoH to literal resolvers (`8.8.8.8`/`8.8.4.4`/`1.1.1.1`/`1.0.0.1`) | ✅ | Sample-specific; not in vendor summaries. |
| `P-c2get` | C2 check-in `GET /` + `Host` + `Connection: close`, no User-Agent | ✅ | Matches HTTP C2 theme. |
| `P-upload` | Channel-B ring → ZIP pack → upload sink `0x43bd6f`; upload ring `0x400 x 0xc` | ◐ | Sink and ZIP path mapped; no captured upload request. |
| `P-launchers` | Launcher modes: `1` process executor, `2` conhost `--headless`, `3` rundll32, `4` PowerShell `-File`, `5` unhandled, `6` msiexec | ✅ | Gen Digital's WordlistLoader also uses conhost/rundll32; the full WordlistLoader chain is not matched. **No runas mode.** |
| `P-powershell` | PowerShell runner: `-File` and base64 stdin → `[scriptblock]::Create` | ✅ | eSentire's chain is PowerShell-heavy; capability overlap. |
| `P-taskexec` | Task executor `0x421fde` routes by first byte; dispatcher `0x40d800` modes 0–8 | ◐ | Executor input provenance unresolved. |
| `P-inbound` | Inbound tasking from server data | ❓ | Dispatcher/launcher map exists; response path is wipe-only; VM grammar unknown. |

### 2.4 C2

| ID | Capability | Status | Research alignment / notes |
| :--- | :--- | :---: | :--- |
| `C-seeds` | Static domain seeds `llm.irongatepfs.cc`, `audit.zenlinkrtu.cc` x3, `typekit.net` | ◐ | Only `llm.irongatepfs.cc` is independently decoded; the others are carried-forward/primed. Live URL/port unknown. |
| `C-vocab` | HTTP/1.1 vocabulary: `https`/`http`, `POST`, `chunked`, `Transfer-Encoding`, `Content-Length`, `Host`, `close`, `Domain` | ✅ | Matches HTTP C2 theme. |
| `C-sspi` | Schannel TLS via Microsoft Unified Security Protocol Provider | ✅ | Matches encrypted C2 theme. |
| `C-perrun` | Per-run traffic keys from volatile `KUSER_SHARED_DATA` | ✅ | eSentire 4.0.2 uses ECDH P-256 + ChaCha20-Poly1305; different key exchange. |

### 2.5 Host

| ID | Capability | Status | Research alignment / notes |
| :--- | :--- | :---: | :--- |
| `M-persist` | Persistence (Run keys, services, tasks, WMI, COM, Startup) | ⛔ | Confirmed none in the artifacts. No write-capable autostart API or string. |
| `M-inject` | Injection into `svchost.exe`/`explorer.exe` and Defender name | ❓ | Manual map into `vlc.exe` is proven, and the payload contains a create-suspended `SysWOW64\dllhost.exe` + APC injector (`0x420630`) plus `NtOpenProcess` sites (incl. `PROCESS_DUP_HANDLE` + `NtDuplicateObject`) - see STEP 14. svchost/explorer injection remains incident-account only; no `NtWriteVirtualMemory`/`WriteProcessMemory`/`VirtualAllocEx`/`CreateRemoteThread` evidence. |

---

## 3. Research features vs. this sample

This table covers features that are prominent in the vendor reporting but are not separate entries in the 49-item inventory.

| Research feature | Source | This sample | Status |
| :--- | :--- | :--- | :---: |
| ClickFix → HTA → PowerShell → 32-bit shellcode loader | eSentire 4.0.2 | Different chain: Ren'Py dropper → trojanized VLC → manual-mapped Rust PE32. | ➖ |
| 128-byte XOR + aPLib reflective loader; erase PE headers | eSentire 4.0.2 | Manual map + header wipe in the loader; aPLib/128-byte XOR loader not matched. | ◐ |
| XTEA string encryption (`xtea_decrypt_buf`, delta `0x9E3779B9`) | eSentire 4.0.2 | No XTEA decrypt routine or 128-bit key schedule matched. `0x9E3779B9` appears as an arithmetic constant in many places, so presence alone is not evidence. | ➖ |
| djb2-XOR RecycledGate/FreshyCalls 44-SSN table; XOR key `0x0E53D952` | eSentire 4.0.2 | Different resolver/hash; SSN slots, masks and WoW64 door jumps are present. | ➖ (capability ✅ analogous) |
| XOR-encoded SSNs decoded before `WoW64Transition` | eSentire 4.0.2 | SSN slots are static/XOR-masked and decoded before door jumps. | ✅ analogous |
| PEB.BeingDebugged; `NtQueryInformationProcess` debug port/object/flags; hardware breakpoints; `ThreadHideFromDebugger` | eSentire 4.0.2 | `P-antivm` includes `NtQueryInformationProcess`, thread hide and Dr-register checks. Exact routine/offsets not matched. | ✅/◐ |
| Kaspersky-driver geofence (`klif.sys`, `kldisk.sys`, `klhk.sys`, `kneps.sys`) | eSentire 4.0.2 | No `kaspersky`/`klif`/`kldisk` strings in the payload or loader. | ❌ |
| Ukraine keyboard-layout geofence (`0x22`) | eSentire 4.0.2 | No `ukraine`/`keyboard` strings; no `GetKeyboardLayout` path matched. | ❌ |
| Token-privilege anti-sandbox check (`NtOpenProcessToken` + `NtQueryInformationToken`) | eSentire 4.0.2 | `NtOpenProcessToken` slot/stub exists but is unreferenced; `NtQueryInformationToken` is not resolved. | ❌ |
| <5 installed programs; <6 processes; VM/sandbox process names | eSentire 4.0.2 | No matching registry/process checks or process-name strings. | ❌ |
| ECDH NIST P-256 + ChaCha20-Poly1305 C2 | eSentire 4.0.2 | No P-256/ChaCha constants; C2 uses Schannel TLS and per-run keys. | ➖ |
| Config envelope: Base64 + XOR key `852149723\x00` | eSentire 4.0.2 | Config is AES-256-GCM with an authenticated 4-blob envelope. | ➖ |
| 65 browsers / 27 new browser targets | eSentire 4.0.2 | Browser theft confirmed; the expanded product list and Perplexity Comet/Norton/AVG/etc. are not matched. | ◐ |
| 165 wallet extensions / 137 desktop wallets | eSentire 4.0.2 | No wallet product names or extension IDs. Generic Chromium extension storage can capture wallet-extension data opportunistically; no wallet parser/decryption. | ❌ |
| Discord harvesting | eSentire 4.0.2 | No Discord string, path or parser. Generic browser storage can capture a web token opportunistically. | ❌ |
| Signal harvesting (`config.json`, `*.sqlite`, `attachments.noindex`) | eSentire 4.0.2 | No Signal string/path. | ❌ |
| Downloads file grabber (~80 patterns: seeds, keys, `.kdbx`, `.wallet`, etc.) | eSentire 4.0.2 | Generic recursive grabber with 34 extension tokens; no Downloads-specific path or seed/key patterns matched. | ◐ |
| Password-manager globs (Bitwarden, 1Password, RoboForm, NordPass) | eSentire 4.0.2 | No matching product strings or `.kdbx` glob. | ❌ |
| Control-flow flattening | Gen Digital 4.3.3-alpha1 | Not identified; the payload uses a parity-gated decoy maze. | ➖ |
| splitmix64-style string cipher | Gen Digital 4.3.3-alpha1 | String layer is XOR/lazy-accessor; no splitmix64 match. | ➖ |
| Per-resolver multiply-rotate-XOR API hashing | Gen Digital 4.3.3-alpha1 | `0x407f70` is a multiply-rotate-XOR construction (six operation orders, variants 0–5). Analogous primitive, different build. | ◐ |
| WoW64 syscall hardening / x64 Heaven's Gate trampolines | Gen Digital 4.3.3-alpha1 | Heaven's Gate confirmed in the loader; exact x64 trampolines/hardening not matched. | ◐ |
| ABE bypass | Gen Digital 4.3.3-alpha1 | Not evidenced. | ❌ |
| WordlistLoader: conhost `--headless` + rundll32, unhooking, ETW bypass, wordlist/UUID shellcode | Gen Digital 4.3.3-alpha1 | Launcher modes 2/3 overlap; no WordlistLoader, unhooking or ETW bypass. | ➖ |
| NTSockets C2 / no `ws2_32` | Proofpoint | Raw AFD sockets confirmed. | ✅ |
| C++ MaaS / ACR rebrand | Proofpoint | Payload is Rust; family context only. | ➖/❓ |
| Steam/Telegram dead drops removed | Proofpoint | No Telegram; Steam collection still present. The statement concerns exfil infrastructure. | ➖ |
| Browser credentials/cookies/autofill, wallets, credit cards, messaging tokens, encrypted C2 | Aviatrix 2026 | Credentials/cookies/autofill and encrypted C2 confirmed; wallets/cards/messaging are opportunistic at most. | ◐ |
| Latin America targeting | Aviatrix 2026 | No geofencing or region-specific logic. | ➖ |

---

## 4. Deep dive: screenshot capture (resolved)

### 4.1 Verdict

**✅ Confirmed.** The payload contains a complete full-screen capture routine starting at `0x413993`. It resolves ten GDI entry points, captures the screen with `BitBlt`, builds either a BMP or a JPEG, adds the result to the in-memory ZIP, finalizes the archive, and calls the upload sink.

**Residual gap:** the function has no direct `call`/`jmp`/immediate reference in the static image. It may be reached through the payload's runtime-populated dispatch/VM table. The capture *mechanism* is confirmed; the *task ID/reachability* is not.

### 4.2 GDI capture prologue

Descriptors are 16-byte multiply-rotate-XOR structs consumed by `0x4072c0`. The call-site seed and variant select the hash order.

| Descriptor | API | Seed | Variant | Resolver call |
| :--- | :--- | :--- | :---: | :--- |
| `0x471a10` | `GetDC` | `0xf9a0c80a` | 5 | `0x4139b4` |
| `0x471a20` | `ReleaseDC` | `0xcac34967` | 2 | `0x4139e1` |
| `0x471a30` | `CreateCompatibleDC` | `0xe5128841` | 0 | `0x413a10` |
| `0x471a40` | `CreateCompatibleBitmap` | `0x4f38c46a` | 1 | `0x413a3e` |
| `0x471a50` | `SelectObject` | `0xd5182eab` | 5 | `0x413a68` |
| `0x471a60` | `BitBlt` | `0x5ae181d5` | 2 | `0x413a92` |
| `0x471a70` | `GetDIBits` | `0x3e53774b` | 5 | `0x413abc` |
| `0x471a80` | `DeleteObject` | `0x196c7a8f` | 4 | `0x413aea` |
| `0x471a90` | `DeleteDC` | `0x9449e7ae` | 2 | `0x413b12` |
| `0x471aa0` | `GdiFlush` | `0x35343ac0` | 3 | `0x413b3e` |

### 4.3 Capture sequence

1. `0x413bd8` — `GetDC(NULL)`.
2. `0x413be4` — load `win32u.dll`; `0x413c04` resolve it.
3. `0x413c51` / `0x413c5b` — `NtGdiGetDeviceCaps(hdc, 8)` = `HORZRES`; `NtGdiGetDeviceCaps(hdc, 10)` = `VERTRES`.
4. `0x413c68` — `ReleaseDC(NULL, hdc)`.
5. `0x413ca1` — `GetDC(NULL)` again; `0x413cae` `CreateCompatibleDC`; `0x413cc1` `CreateCompatibleBitmap(hdc, width, height)`; `0x413ccd` `SelectObject`.
6. `0x413cf9` — `BitBlt(hdcMem, 0, 0, width, height, hdc, 0, 0, 0x40cc0020)` = `SRCCOPY | CAPTUREBLT` (layered-window capture).
7. Fallback `0x413d2b` — `BitBlt(..., 0xcc0020)` = `SRCCOPY` if the `CAPTUREBLT` call fails.
8. `0x413d3e` — `GdiFlush`; `0x413d4b` restore `SelectObject`; `0x413d53` `DeleteDC`; `0x413d58` `DeleteObject`.
9. If `BitBlt` failed, `0x413d62` builds a BMP manually: `BM` header at `0x413e4e`, `BITMAPINFOHEADER`, pixel copy via `GetDIBits`.
10. If `BitBlt` succeeded, `0x413d5d` jumps to `0x413f1e` for the GDI+ JPEG path.

### 4.4 GDI+ JPEG encoder

| Descriptor | API | Seed | Variant | Resolver call |
| :--- | :--- | :--- | :---: | :--- |
| `0x471ad0` | `GdiplusStartup` | `0xb5954f8e` | 4 | `0x41403e` |
| `0x471ae0` | `GdiplusShutdown` | `0x576ff8b5` | 4 | `0x41406c` |
| `0x471af0` | `GdipCreateBitmapFromGdiDib` | `0xc0fc4a15` | 2 | `0x41409d` |
| `0x471b00` | `GdipDisposeImage` | `0xe45c4da9` | 1 | `0x4140cf` |
| `0x471b10` | `GdipSaveImageToStream` | `0x4c61240d` | 5 | `0x414100` |
| `0x471b20` | `GdipGetImageEncodersSize` | `0x2ac4daab` | 3 | `0x414132` |
| `0x471b30` | `GdipGetImageEncoders` | `0x5f67e56c` | 5 | `0x414160` |
| `0x471b40` | `GdipGetImageWidth` | `0x7ba1c5bf` | 0 | `0x41418d` |
| `0x471b50` | `GdipGetImageHeight` | `0xba2d378b` | 2 | `0x4141bb` |

Module/allocator resolution:

| Descriptor | Target | Inline hash | Variant | Notes |
| :--- | :--- | :--- | :---: | :--- |
| `0x471ac0` | `gdiplus.dll` | `0xe28af5` | 4 | `LdrLoadDll` fallback string at `0x4744cc`. |
| `0x471b60` | `ole32.dll` | `0x8610aa76` | 4 | Fallback string at `0x4744e2`. |
| `0x471b80` | `combase.dll` | `0x8520de03` | 2 | Fallback string at `0x4744f4`. |
| `0x46f000` | `win32u.dll` | `0x2804d1bd` | 5 | `NtGdiGetDeviceCaps` descriptor at `0x46f030` (seed `0xe0db8192`, variant 2). |
| `0x4711a0` | `kernel32.dll` | `0xb74590f8` | 4 | `GlobalAlloc`/`GlobalFree`/`GlobalLock`/`GlobalUnlock`/`GlobalSize` descriptors `0x471ba0`–`0x471be0`. |
| `0x471b70` | `CreateStreamOnHGlobal` (ole32/combase) | seed `0xf47b4d88` | 0 | Used to wrap the global memory as an `IStream`. |

JPEG encoder CLSID: `557cf401-1a04-11d3-9a73-0000f81ef32e` (dwords at `0x41456a`, `0x414575`, `0x471b90`).

`GlobalAlloc` / `GlobalFree` / `GlobalLock` / `GlobalUnlock` / `GlobalSize` resolve from `kernel32.dll` at `0x471ba0`–`0x471be0` with seeds `0x4dbab5a0` (v1), `0xaf2749b4` (v5), `0x85134db3` (v4), `0x876ce965` (v5), `0x8c0fd50e` (v1).

### 4.5 Archive staging

| Branch | Entry name | Name blob | Seed | Variant | ZIP add | Finalize / upload |
| :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| BMP | `g/screen/screen.bmp` | `0x47454c` | `0xd41b8a93` | 5 | `0x414888` | `0x4148ad` / `0x414912` |
| JPEG | `g/screen/screen.jpg` | `0x47450c` | `0x668e319f` | 5 | `0x4153a5` | jumps to `0x414894` → `0x4148ad` / `0x414912` |

**Correction to an earlier hypothesis:** `0x40eff0` is a **string decryptor**, not a random filename generator. Both branches allocate `0x14` (20) bytes because the decoded name is 19 characters plus a NUL terminator. The names are fixed `g/screen/screen.bmp` and `g/screen/screen.jpg`, matching `README.md` §13.3. There is no evidence of randomized screenshot filenames.

### 4.6 What remains open

- The external trigger/task ID that calls `0x413993` is not visible as a direct xref. The payload's runtime function-table/VM dispatch is the likely route, but it is not proven.
- The BMP path's manual header construction and `GetDIBits` stride/size helper `0x416799` are mapped but not byte-executed.
- The upload sink `0x43bd6f` is mapped; the upload request format remains partial (`P-upload`).

---

## 5. Deep dive: privilege escalation / UAC

### 5.1 Verdict

**❌ Not evidenced.** There is no privilege-escalation or UAC-bypass capability in the malware-derived artifacts. This is a negative finding, not a missing-data unknown.

### 5.2 Evidence

| Check | Result |
| :--- | :--- |
| Manifest requested execution level | `<requestedExecutionLevel level="asInvoker"/>` at file offset `0xa6c56` (`body_strings.txt`). No `requireAdministrator` or `highestAvailable`. |
| Elevation strings | No `runas`, `fodhelper`, `sdclt`, `cmstp`, `ShellExecute`, `WinExec` or `AdjustTokenPrivileges` strings in the payload or loader. |
| `ShellExecuteExA/W`, `ShellExecuteW/A`, `WinExec` | Inventory-only in `apiname_map.json`; no evidenced call sites. |
| `NtOpenProcessToken` | Slot `0x4a8140` is initialized at `0x403f29`/`0x403f95` and has a syscall stub at `0x451439` (mask `0x48f610`, door `[0x4a8220]`), but the stub has **no caller and no immediate xref** in the image. |
| `NtAdjustPrivilegesToken` | Not present in the 56-slot SSN sweep; no wrapper; no call site. |
| `NtQueryInformationToken` | Not present in the SSN sweep; no token-information query capability. |
| Wrapper identity table | 10 wrappers identified (`wrapper_identities.json`); none is a token-privilege wrapper. |
| Launcher modes | Modes `1` (process executor), `2` (conhost `--headless`), `3` (rundll32), `4` (PowerShell `-File`), `6` (msiexec); mode `5` unhandled. **No `runas` mode.** |
| eSentire 4.0.2 `mw_check_token_lacks_user_privileges` (`0x12B84`) | An anti-sandbox gate: opens the current process token, queries privileges, and exits if the token lacks `SeShutdownPrivilege`/`SeUndockPrivilege` or has no privileges. It never enables a privilege or elevates. It is also from a different C++ build. |

### 5.3 Why the `NtOpenProcessToken` stub does not change the verdict

A resolved syscall stub is only a *potential* API. Privilege escalation requires a call site that uses the token handle and a privilege operation (`NtAdjustPrivilegesToken`, `AdjustTokenPrivileges`, impersonation, or a UAC-bypass launch). This sample has:

- no caller of the `NtOpenProcessToken` stub,
- no `NtAdjustPrivilegesToken`/`AdjustTokenPrivileges`,
- no token-information query,
- no runas/elevation launcher,
- an `asInvoker` manifest.

The stub is best treated as dead code / resolver-table completeness, not capability.

### 5.4 Research context

The eSentire 4.0.2 token routine is an **anti-sandbox check**, not a UAC bypass. The article's statement that the malware exits when the token lacks normal-user privileges is a sandbox-evasion heuristic. It must not be cited as evidence of privilege escalation in this Rust payload.

---

## 6. Bottom line

1. **The sample is a genuine infostealer with a broad collection surface:** Chromium/Firefox credential and cookie theft, Cursor tokens, Steam data, BIP39 seed phrases, recursive file collection, screenshots, in-memory ZIP packaging, raw AFD sockets, DoH, Schannel TLS, and extensive anti-VM/anti-debug.
2. **The screenshot capability is confirmed, not merely staged.** The full GDI capture + GDI+ JPEG/BMP + ZIP/upload chain is resolved. The only residual gap is the external task trigger/reachability.
3. **Privilege escalation is not evidenced.** The manifest is `asInvoker`, no elevation strings/APIs are used, the token stub is unreferenced, and the eSentire token check is anti-sandbox behavior in a different build.
4. **Most eSentire 4.0.2 headline features are out-of-variant for this Rust payload:** XTEA strings, RecycledGate/FreshyCalls djb2-XOR SSNs, ECDH/ChaCha20 C2, Kaspersky/Ukraine geofences, 65 browsers/165 extensions/137 wallets, Discord/Signal, Downloads-specific grabber, and password-manager globs. Some capabilities are analogous (direct syscalls, Heaven's Gate, raw AFD/NTSockets, multiply-rotate-XOR hashing, anti-debug), but the implementations differ.
5. **Family attribution remains medium-confidence.** The artifact is consistent with the ACR/Amatera + MawaStealer cluster, but the Rust codebase and `4.6.7-alpha1` build string distinguish it from the C++ 4.0.2 and 4.3.3-alpha1 builds. Family name is not code-proven.

### Residual gaps

- Screenshot task trigger / function-table entry for `0x413993`.
- File-grabber include/exclude direction per token (`P-files`).
- Upload request format (`P-upload`).
- Task-executor input provenance (`P-taskexec`).
- Inbound tasking grammar and VM handler identities (`P-inbound`).
- Live C2 URL/port and primary/fallback domain roles (`C-seeds`).
- Cross-process injection (`M-inject`).
- Family/campaign identity.

### Reference files

- `analysis/AMATERA_RESEARCH_REFERENCES.txt` (index and scope note)
- `analysis/reference_ESENTIRE_Amatera_4.0.2_2026-05-14.txt`
- `analysis/reference_PROOFPOINT_Amatera_2025-06-16.txt`
- `analysis/reference_GENDIGITAL_Amatera_4.3.3-alpha1_2026-08-18.txt`
- `analysis/reference_AVIATRIX_Amatera_2026.txt`
- `analysis/AMATERA_TRIAGE_LOG.txt` (action log)
- `analysis/emu/browser_theft_findings.md` (screenshot chain)
- `analysis/emu/capability_negative_scan.md` (UAC/privesc)
- `analysis/emu/capability_inventory.json` (status backbone)
- `CAPABILITY_REPORT.md` (synthesis)

**No sample was executed while producing this tick-list.**
