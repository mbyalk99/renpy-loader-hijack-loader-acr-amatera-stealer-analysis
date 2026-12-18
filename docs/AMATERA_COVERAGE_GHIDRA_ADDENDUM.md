# AMATERA Coverage Checklist - Ghidra Session Addendum

Date: 2026-12-17
Method: static decompilation of `pool_decoded.bin` in Ghidra 12.2 via MCP bridge.
Never executed. SHA-256 `df9a5f17615a39dedfc4d596f7ac18e5ee100c94d71d8391e1e20c9ed9204992`.
This addendum records **deltas only** - it does not re-mark the 170-item checklist.
Every row cites a function address decompiled in this session.
Full session detail: `capability-log.md` (project root).

## Newly strengthened items

| item | prior | evidence in this session | anchor |
|---|---|---|---|
| 1.01 saved-password theft | [x] | Chromium collector builds `Login Data`, `Login Data For Account`, `-wal` paths | `FUN_004253b2` |
| 1.02 / 1.13 cookie theft | [x] | `\Cookies`, `\Network\Cookies`, `\cookies.sqlite` decoded at collector call sites | `FUN_004253b2`, `FUN_004301d6` |
| 1.09 profile info | [x] | Per-profile iteration driving collectors; `prefs.js` UUID mapping | `FUN_0045c976`, `FUN_0041c180` |
| 1.15 extension data | [x] | Extension records scanned and parsed as BIP39 index arrays | `FUN_00415843` |
| 1.21 Firefox targeting | [x] | Firefox store paths (`key4.db`, `cert9.db`, `cookies.sqlite`, `logins.json`) built | `FUN_004098fe`, `FUN_004301d6` |
| 2.06 wallet credential theft | [x] | Full mnemonic engine: embedded BIP39 list (XOR 0xA7), 11-bit indices, up to 24 words, verified/unverified split | `FUN_00415843` |
| 3.02 stored passwords | [x] | `g/extension/passwords` bucket staged and uploaded | `FUN_00415843` |
| 3.08 / 3.09 / 3.14 dev credentials | [x] | `state.vscdb` parsed by hand-rolled SQLite b-tree reader; `accessToken` rows -> `tokens.txt` | `FUN_004690b8` |
| 6.06 database file collection | [x] | SQLite files are not just copied - they are parsed (varint, serial types, cell walk) | `FUN_004690b8` |
| 6.16 sensitive app data | [x] | Steam (`\??\<install>\config\loginusers.vdf`), Cursor, Chromium/Firefox collectors all mapped | `FUN_0044c828`, `FUN_004690b8`, `FUN_004253b2` |
| 8.01 / 11.02 / 11.13 launcher modes | [x] | Dispatcher routes `'1'..'6'`; decoded templates: `cmd /d /s /c ""...""`, `msiexec.exe /i <msi> /qn /norestart`, `SysWOW64\...\rundll32.exe ... ,#1`, `powershell ... -NoProfile -NonInteractive -ExecutionPolicy Bypass -File`, `conhost.exe` | `FUN_004209a0`, `FUN_0046c307` |
| 8.08 collection packaging | [x] | ZIP builder emits `PK\x03\x04` entries, central directory (`PK\x01\x02`) and EOCD (`PK\x05\x06`) | `FUN_00454d50`, `FUN_004550b8` |
| 8.09 stolen information transmission | [x] | Ring consumer -> ZIP -> upload enqueue -> AFD send; sender queue head/tail `0x4c4c68/6c` | `FUN_0044d42d`, `FUN_0043d2bb`, `FUN_0043b46e` |
| 9.10 NTSockets communication | [x] | `\Device\Afd` IOCTL sequence BIND `0x12003` / CONNECT `0x12007` confirmed | `FUN_0043b46e`, `FUN_0043b1a6` |
| 9.11 obfuscation | [x] | Eight string-decoder variants + shared PRNG (`seed^0x4b85ecb3`) transcribed; 30+ strings decoded from raw file bytes | `FUN_00417e73` family, `FUN_00402393` |
| 11.01 process injection | [~] | Injector confirmed: `\dllhost.exe` path built against system dir, `CreateProcessW` resolved, suspended spawn + STARTUPINFO | `FUN_00420630` |
| 11.05 credential database access | [x] | Browser/Steam/Cursor stores opened and parsed | see above |

## Items explicitly unchanged

- **11.01** stays [~]: `svchost.exe`/`explorer.exe` injection remains unproven in artifacts; only the `dllhost.exe` path is statically confirmed here.
- **11.11** stays [?]: upload request body still not captured; volume unknown.
- **1.19 / 1.20 / 1.22** stay [~]: browser vendor strings are runtime-supplied; the dispatcher takes the product from config, matching this session's `FUN_0045c976` (type `1` = Chromium layout, type `2` = Firefox layout).
- **Section 10 (persistence)**: all 20 remain unticked - nothing in this session shows registry writes, services, tasks, or startup changes. Registry access seen is read-only.
- **5.13 / 5.18**: no new evidence.

## Caveat

A mark here means the behavior is present in the analyzed artifacts, verified at decompiler level - not observed on a victim. The injector's control flow is flattened and the API resolver is hash-obfuscated; function-level roles are certain, byte-level semantics are not.
