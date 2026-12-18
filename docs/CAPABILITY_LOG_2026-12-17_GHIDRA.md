# Capability Log - pool_decoded.bin (Ghidra MCP session)

> Caveat: entries here are artifact-bounded conclusions from static decompilation, not a full scan and not proof of absence. "Not evidenced" means only "not present in the analyzed artifacts". Runtime-resolved APIs (hash resolver, VM tables, encrypted config) can hide capabilities that never appear statically.


Payload: `pool_decoded.bin` - SHA-256 `df9a5f17615a39dedfc4d596f7ac18e5ee100c94d71d8391e1e20c9ed9204992`
(707,072 B PE32, x86 32-bit, image base `0x400000`, header wiped, entry point decoy `0xce8e261d`).
Never executed on host; static analysis only. Ghidra project: `pool_decoded1.bin`.

---

## 2026-12-17 06:0x - Session start

**Program facts**
- PE32 loaded in CodeBrowser, `x86:LE:32:default`, 0 functions at start (header wiped, decoy EP).
- Functions created manually at known anchors from the repo's prior analysis.

**Confirmed via Ghidra MCP**

1. **Launcher dispatcher** `FUN_004209a0` @ `0x4209a0` - routes on the first char of a command string:
   - `'1'` -> `FUN_00420f90` (process executor)
   - `'2'` -> conhost/headless path (`FUN_00424268`/`0x4242a5`/`0x4242e1` helpers)
   - `'3'` -> lazy string assembly ("SysWOW64" + "rundll32" + ",#1") then executor
   - `'4'` -> `FUN_0046c307` (PowerShell runner)
   - `'5'` -> unhandled (falls through to `return 0`)
   - `'6'` -> lazy string assembly then executor
   (Matches README Part V §37 static verdict.)

2. **Lazy string decoder** `FUN_00417e73` @ `0x417e73` - decrypts inline strings:
   - `prng = FUN_00402393(seed ^ 0x4b85ecb3)`
   - for each dword: `byte = (((dword + prng) ^ seed) >> (8*j)) & 0xff`, stop on 0 byte or max length.
   - Cross-checked against `analysis/emu/payload_strings_expanded.txt`:
     - call `0x420d03` -> blob `0x479ea0`, seed `0x147d4bd7`, 3 dwords => `"SysWOW64"`
     - call `0x420d60` -> blob `0x479ee0`, seed `0x49b76779`, 1 dword => `",#1"`
   - Sibling decoders with the same call shape: `FUN_00423b1d`, `FUN_00423e09`, `FUN_0041671b`, `FUN_0040eff0`, `FUN_004227ce`.

3. **Process executor** `FUN_00420f90` @ `0x420f90`:
   - Output struct: `[0]` success flag, `[1]` exit code (`0xffffffff` init), `[2]` status (`0x102` init).
   - Expands/resolves the target path (`FUN_0042286f`), concatenates command + arguments.
   - Creates the process (`FUN_00422920`); if `param_4 == 0` returns "launched, not waited" (success without exit code).
   - Else waits via `NtWaitForSingleObject` wrapper (`0x451401`), then resolves the exit-code API by hash (`FUN_004082f0(...0xb74590f8, 4)` -> `FUN_004072c0`) and sets success if exit code equals the expected value or is 0.

4. **PowerShell runner** `FUN_0046c307` @ `0x46c307`:
   - Status slot `_DAT_004cf004` (native slot table entry): 0 = ok, 1 = empty script, 2 = precheck fail, 3 = build fail, 4 = create fail.
   - Builds command line `<powershell exe> <2-char switch> <16-char switch> "<script>"` in a 0x3ff-wchar buffer.
   - STARTUPINFO `cb = 0x44`, `dwFlags = 1`; calls `CreateProcessW` through native slot `_DAT_004cf008` (confirmed by call shape: startupinfo @ +5, processinfo @ +1).
   - Waits on the child (`FUN_0046cca1`) and returns the result.

**Native slot table (0x4cf000) - confirmed this session**
- `0x4cf004` = status slot for the launcher family
- `0x4cf008` = `CreateProcessW`
- `0x4cf048/0x4cf04c/0x4cf050` = lazily-built string caches used by the PowerShell runner

**Next targets**
- `FUN_0042286f` (path resolution), `FUN_00422920` (process creation), `FUN_0046c603`/`FUN_0046c6ad` (PS prechecks), `FUN_0046c84f` (PS exe lookup), `FUN_00424268` cluster (conhost/headless), `FUN_00421241` (string assembly).

---

## 2026-12-17 06:30 - Decoder family cracked

**PRNG** `FUN_00402393` @ `0x402393`: `u=(x>>16^x)*0x7feb352d; u=(u>>15^u)*0x846ca68b; return u>>16^u` (32-bit wrapping).
Every string decoder seeds it with `seed ^ 0x4b85ecb3`, takes the first output, and emits bytes at 8-bit shifts until a zero byte or max length.

**Decoder family (8 members) - byte transform per dword, then `>> 8j`:**
| decoder | transform |
|---|---|
| `0x417e73` | `(dw + prng) ^ seed` |
| `0x423666` | `bswap(dw + seed)` |
| `0x41671b` | `(dw ^ prng) - seed` |
| `0x40eff0` | `bswap(dw ^ seed)` |
| `0x423e09` | `bswap((dw + prng) ^ seed)` (carries global anti-tamper churn) |
| `0x423eed` | `bswap((dw ^ prng) - seed)` (carries anti-debug noise calls) |
| `0x4227ce` | `dw ^ seed` (best effort: shift index driven by noise fns) |
| `0x423b1d` | `dw + seed` (control-flow flattened) |

**Deliverable:** `ghidra-scripts\DecodeStringCalls.py` - decompiler-based (walks high pcode CALL ops, so calling-convention quirks don't matter), decodes every constant-argument call site, writes `=> "plaintext"` as an EOL comment, prints a table. Run via Script Manager in CodeBrowser.

---

## 2026-12-17 07:00 - String blobs decoded from raw file bytes

Method: `ghidra-scripts\decode_from_file.py` - maps VA to file offset via `pe_parse.json` sections (.text RVA 0x1000/.rdata 0x6f000/.data 0x8f000/.rsrc 0xd0000/.reloc 0xd1000), reads dwords read-only, tries all 8 transforms, prints printable results. Cross-checked against `payload_strings_expanded.txt` - exact agreement on every overlapping row.

| blob | decoded | used by |
|---|---|---|
| 0x479e60 | `rundll32.exe` | dispatcher |
| 0x479ca0 | `System32` | dispatcher |
| 0x479ce0 | `conhost.exe` | dispatcher '2' |
| 0x479d20 | `System32` | dispatcher |
| 0x479f20 | `msiexec.exe` | dispatcher '6' |
| 0x479f60 | `System32` | dispatcher '6' |
| 0x479fa0 | `/i ` | msiexec args |
| 0x479fe0 | ` /qn /norestart` | msiexec args |
| 0x479ea0 | `SysWOW64` | dispatcher '3' |
| 0x479ee0 | `,#1` | rundll32 suffix |
| 0x479ae0 | `"` | executor joins |
| 0x479b20 | ` ` | executor joins |
| 0x48eacc | `"` | PowerShell runner |
| 0x48eb0c | `" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "` | PowerShell runner (decoder 0x40fe08 = add_xor variant) |

**Reconstructed command templates**
- PowerShell: `powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "<script>` (quoted)
- rundll32: `SysWOW64\...\rundll32.exe ... ,#1`
- msiexec: `msiexec.exe /i <msi> /qn /norestart`
- conhost.exe helper for the '2' route

Note: Ghidra-side EOL annotation could not be applied through the MCP bridge (no comment/script tools exposed); decoded table recorded here instead.

---

## 2026-12-17 07:30 - Command-path cluster decoded

**Functions**
- `FUN_0042286f` @ `0x42286f` - join helper: resolves base string, lazily decodes separator `" "` (blob `0x479aa0`, seed `0x782ff6b9`), returns `base + " " + name` (frees intermediates). Used by the executor to build command lines.
- `FUN_0046c603` @ `0x46c603` - precheck: resolves `CreateProcessW` once into slot `0x4cf008` (hash resolver `0xb74590f8`), returns availability. Anti-tamper PRNG churn mixed in.
- `FUN_0046c6ad` @ `0x46c6ad` - precheck: resolves three more API pointers into slots `0x4cf030/34/38`; success requires all three non-null.
- `FUN_0046c84f` @ `0x46c84f` - PowerShell path builder: queries the current module path into a 0x104 buffer, strips trailing `\`/`/`, then appends `\System32\WindowsPowerShell\v1.0\powershell.exe` (`0x48ea8c`) or the WOW64-native `\Sysnative\WindowsPowerShell\v1.0\powershell.exe` (`0x48ea4c`) depending on the runtime check.
- `FUN_00421241` @ `0x421241` - string assembly: builds `WINDIR=` + value (blob `0x479ba0`), formats via `FUN_00439784` into a 0x104 buffer, post-processes and returns the string.

**Newly decoded strings**
| blob | decoded |
|---|---|
| 0x479aa0 | `" "` (space joiner) |
| 0x479ba0 | `WINDIR=` |
| 0x48ea8c | `\System32\WindowsPowerShell\v1.0\powershell.exe` |
| 0x48ea4c | `\Sysnative\WindowsPowerShell\v1.0\powershell.exe` |

**Capability note:** PowerShell is located relative to the malware's own module directory, with WOW64 awareness (`Sysnative`), i.e. it does not rely on `%PATH%`.

---

## 2026-12-17 08:00 - Path/string helpers

**Functions**
- `FUN_00423d1e` @ `0x423d1e` - trim trailing `\`/`/` from a path while length > 3 (keeps `C:\`).
- `FUN_00423d46` @ `0x423d46` - join `path + sep + name` with exactly one separator: if the path already ends with `\`/`/` (or is empty) sep = `""` (blob `0x479c20`, maxlen 1 -> empty), else sep = `"\"` (blob `0x479be0`, seed `0xeedc935`).
- `FUN_00439784` @ `0x439784` - environment-block lookup: walks the PEB environment strings, matches `NAME=` (checks `0x3d`), copies the value into a bounded (0x104) buffer; returns 0 if not found or too long.

**Newly decoded strings**
| blob | decoded |
|---|---|
| 0x479be0 | `\` |
| 0x479c20 | `` (empty; maxlen 1) |

**Pending:** `0x420630` (APC injector) is not yet defined as a function in Ghidra - needs F at that address in CodeBrowser.

---

## 2026-12-17 08:20 - Command wrapping + anti-tamper helpers

**Functions**
- `FUN_004235e6` @ `0x4235e6` - quote wrapper: copies a string into a new buffer wrapped in `"..."`.
- `FUN_00421458` @ `0x421458` - command-line builder: `/d /s /c "` + `"<cmd>"` + `"` (decoded blobs below), i.e. the standard `cmd.exe /d /s /c ""<command>""` form.
- `FUN_00424268` / `FUN_004242a5` / `FUN_004242e1` @ `0x424268/0x4242a5/0x4242e1` - anti-tamper PRNG state mixers over `DAT_0048f768..74`; no functional logic (the "noise" seen inside the decoders).

**Newly decoded strings**
| blob | decoded |
|---|---|
| 0x479de0 | `/d /s /c "` |
| 0x479e20 | `"` |

---

## 2026-12-17 08:45 - Command buffer + completion helpers

**Functions**
- `FUN_00420600` @ `0x420600` (48 B) - context-reset helper: `[ctx+0xb0]=0`, `[ctx+0xc4]+=0x14`, `[ctx+0x14] &= 0xfffffff0` (16-byte alignment). Created during the injector attempt; the injector at `0x420630` remains undefined (disassembly misalignment `E4 ??`).
- `FUN_0046cacd` @ `0x46cacd` - bounded append: ANSI string -> UTF-16 buffer, returns 1 if fully appended, 0 on overflow.
- `FUN_0046cb5b` @ `0x46cb5b` - bounded append: UTF-16 string -> UTF-16 buffer, same return convention.
- `FUN_0046cca1` @ `0x46cca1` - post-spawn completion helper: obfuscated table-indexed indirect call, then exit-code retrieval via slot `0x4cf038`, sets launcher status `_DAT_004cf004` to 10/11/12. Nonzero return marks the launch successful (`_DAT_004cf004 = 0`).

**Note:** all three `0x46cxxx` helpers carry the same anti-tamper PRNG churn pattern in their control flow.

---

## 2026-12-17 09:15 - API resolver core

**Functions**
- `FUN_004082f0` @ `0x4082f0` - hash-based API resolver: PEB/Ldr module walk (`FUN_004088e2`, `FUN_00408906`, `FUN_0040890a`, `FUN_004675f5`, `FUN_004675b4`), export-name hashing with obfuscated constants (e.g. `DAT_0046fc0c ^ 0xb83f4a23`). Central to every native call in the payload.
- `FUN_004072c0` @ `0x4072c0` - resolved-pointer fetch wrapper around `FUN_004089af`; jump table unrecoverable statically.
- `FUN_00422920` @ `0x422920` - process-creation core (heavily control-flow flattened; decompiler emits many "unreachable block" warnings).

**Assessment:** these three are intentionally hostile to static decompilation (flattening, constant obfuscation, indirect jumps). Their roles are established; internals are better left to the runtime-table/emulation approach documented in the repo (P1/P2 sessions). Prefer tractable targets: string tables, data structures, simple helpers.

---

## 2026-12-17 09:40 - ZIP staging entry

**Function**
- `FUN_00454d50` @ `0x454d50` - ZIP entry-add routine (staging builder): validates args, initializes the CRC machinery (`FUN_00456a96/0x456ae3/0x456b4e/0x456b40`), enforces bounds (filename length <= 0x1000 via the `0xfffff000` compare, data size below ~0x5f00000), allocates the entry buffers and copies the entry name.

**Not yet defined in Ghidra (needed for next round):** `0x4550b8` (ZIP finalize), `0x447c20` (traffic key schedule), `0x411794` (NT directory walker), `0x4639bb`/`0x464dd0` (response extractor).

---

## 2026-12-17 10:00 - ZIP finalize, directory walker, response helpers

**Functions**
- `FUN_004550b8` @ `0x4550b8` - ZIP finalize: iterates entries, writes central-directory headers (`PK\x01\x02` = `0x2014b50`) and the EOCD record (`PK\x05\x06` = `0x6054b50`); entry count must stay below `0x10000`.
- `FUN_00411794` @ `0x411794` - NT directory walker: 64 KB buffer, `NtQueryDirectoryFile`-class loop (stop on `0x80000006` STATUS_NO_MORE_FILES); the file-grabber core.
- `FUN_004639bb` @ `0x4639bb` - zero-fill (up to length) then free - the wipe routine used on response buffers.
- `FUN_00464dd0` @ `0x464dd0` - base64 decoder: length probe then decode into a new buffer (length out via pointer, null-input safe).

**Still undefined:** `0x447c20` (per-run traffic key schedule).

---

## 2026-12-17 10:40 - Injector + channel-B consumer (post auto-analysis)

After running Auto Analyze, previously unreachable functions are now defined.

**Functions**
- `FUN_00420630` @ `0x420630` - the injector (now defined): size-validates the payload blob, resolves `CreateProcessW` (hash `0xb74590f8`), builds `\dllhost.exe` (blob `0x479a60`) against the system directory, fills STARTUPINFO and spawns the child suspended; flattened control flow, many unreachable-block warnings. Matches README §32 create-suspended + APC injector.
- `FUN_00447c20` @ `0x447c20` - per-run traffic key-schedule routine: 23 parameters, heavily obfuscated (KUSER_SHARED_DATA seeded per the repo). Internals hostile to static reading; role only.
- `FUN_0044d42d` @ `0x44d42d` - channel-B ring consumer: pops a ring entry (`FUN_00454997`), decodes staging prefix from blob `0x48a760`, ZIP-adds (`FUN_00454d50`) and finalizes (`FUN_004550b8`) the entry for upload.

**Newly decoded strings**
| blob | decoded | confidence |
|---|---|---|
| 0x479a60 | `\dllhost.exe` | high |
| 0x48a760 | `g/DBG/DBG_` | low (decoder 0x4227ce is best-effort) |

**Still undefined:** `0x43af80` (one-shot AFD send worker).

---

## 2026-12-17 11:05 - AFD connect confirmed

- `FUN_0043b46e` @ `0x43b46e` - AFD connect primitive: inet_addr-style dotted-quad parse (`FUN_0043b154`), port conversion (`FUN_0043a536`), then `FUN_0043b1a6(this, 0x12003, ...)` (BIND) and `FUN_0043b1a6(this, 0x12007, ...)` (CONNECT). Matches README §36.
- `0x415c59` (BIP39 decode site) resolves to `FUN_00415843`, a large collection routine - not separable as its own unit.
- `0x43af80` still not defined.

---

## 2026-12-17 11:30 - Capability map from string call sites

Method: `payload_strings_expanded.txt` rows filtered to collection-relevant strings, call sites resolved to containing functions via Ghidra MCP.

| function | size | hits | role (from strings) |
|---|---|---|---|
| `FUN_004253b2` | 6360 | 16 | Chromium collector: `Network\Cookies`, `Login Data`, `For Account`, `-wal` |
| `FUN_0042f3dc` | 2968 | 16 | second Chromium collection block (per-profile loop) |
| `FUN_004301d6` | 2963 | 8 | Firefox collector: `cookies.sqlite`, `logins.json`, `key4.db`, `cert9.db` |
| `FUN_004098fe` | 2440 | 7 | Firefox stores: `key4.db`, `cert9.db`, `key3.db` |
| `FUN_0045c976` | 547 | 4 | browser file copy helper |
| `FUN_0045cb9a` | 503 | 4 | browser file copy helper |
| `FUN_0045e2f0` | 3737 | 4 | unified browser collectors |
| `FUN_00410ee8` | 491 | 3 | Chrome `Local State` / `encrypted_key` / `localstate.key` (App-Bound markers) |
| `FUN_0044c828` | 760 | 3 | Steam: `loginusers.vdf`, `local.vdf`, Steam dir |
| `FUN_0041c180` | 4971 | 2 | `prefs.js` extension-UUID mapping |
| `FUN_00409781` | 376 | 1 | `prefs.js` |
| `FUN_00415843` | 2934 | 1 | `seeds_unverified` staging (BIP39) |
| `FUN_0043fa5c` | 3156 | 1 | Cookies |
| `FUN_0044bab3` | 1083 | 1 | Steam |
| `FUN_0044beee` | 2362 | 1 | Steam |
| `FUN_004690b8` | 2901 | 1 | `accessToken` (Cursor `state.vscdb`) |

**Next decompile targets:** `FUN_00410ee8` (App-Bound markers), `FUN_0044c828` (Steam), `FUN_0045c976` (copy helper) - small and high-value.

---

## 2026-12-17 12:00 - Browser dispatcher, Chrome Local State, Steam orchestrator

**Functions**
- `FUN_00410ee8` @ `0x410ee8` - Chrome `Local State` handler: reads the file, extracts `encrypted_key`, base64-decodes it (`FUN_00464dd0`), parses, and ZIP-adds it as `localstate.key` **still encrypted** (no on-host App-Bound decryption; matches README §30).
- `FUN_0044c828` @ `0x44c828` - Steam orchestrator: install path -> `\config\loginusers.vdf` etc., environment lookup (`FUN_00439784`), collection (`FUN_0044beee`), ZIP add (`FUN_00454d50`), ZIP finalize (`FUN_004550b8`), send (`FUN_0043d2bb`).
- `FUN_0045c976` @ `0x45c976` - browser dispatcher: per profile, type `2` -> Firefox collector (`FUN_004098fe`), type `1` -> Chromium collector (`FUN_0045e2f0`).

**Newly decoded strings** (all with already-cracked transforms)
| blob | decoded |
|---|---|
| 0x48a540 | `\??\` |
| 0x48a580 | `\config\` |
| 0x48a5c0 | `loginusers.vdf` |
| 0x48c99c | `\cookies.sqlite` |
| 0x48c9dc | `\cookies.sqlite` |
| 0x48c89c | `\Cookies` |
| 0x48c8dc | `\Network\Cookies` |
| 0x48c91c | `\Cookies` |
| 0x48c95c | `\Cookies` |

---

## 2026-12-17 12:30 - Cursor state.vscdb SQLite reader

**Function**
- `FUN_004690b8` @ `0x4690b8` - Cursor token extractor: builds `\??\%USERPROFILE%\AppData\Roaming\Cursor\User\globalStorage\state.vscdb`, opens it via `NtCreateFile` (`FUN_004517a9`), validates the SQLite header, walks b-tree pages/cells (varint readers `FUN_0046a0b2`, serial-type classification, text-column extraction), matches key/value rows (e.g. `accessToken`), concatenates them as `name: value` lines, ZIP-adds the result as `tokens.txt` (`FUN_00454d50`), finalizes (`FUN_004550b8`) and sends via the upload sink (`FUN_0043d2bb`).

**Newly decoded strings**
| blob | decoded |
|---|---|
| 0x48e510 | `USERPROFILE=` |
| 0x48e550 | `\??\` |
| 0x48e4d0 | `\AppData\Roaming\Cursor\User\globalStorage\state.vscdb` |
| 0x48e798 | `tokens.txt` |

---

## 2026-12-17 13:00 - BIP39 mnemonic engine

**Function**
- `FUN_00415843` @ `0x415843` - seed/password harvester:
  - Decodes the embedded 2048-word English BIP39 list (XOR `0xA7` over `0x333c` bytes at `0x4748cc`, cached at `DAT_004b05a0`; verified head: `abandon ability able about above absent...`).
  - Records tagged `0x03`: read as arrays of **11-bit word indices** (up to `0x18` = 24 words), each mapped through the word-offset table `0x471c0c`, joined with spaces -> assembled mnemonic.
  - Records tagged `0x02` (printable, len 4..0x40) matched against assembled mnemonics -> classified as verified.
  - Stages three buckets into the exfil ZIP and uploads: `g/extension/seeds` (17), `g/extension/seeds_unverified` (28), `g/extension/passwords` (20). Upload via `FUN_0043bd6f`.

**Newly decoded strings**
| blob | decoded |
|---|---|
| 0x477c08 | `g/extension/seeds` |
| 0x477c48 | `g/extension/seeds_unverified` |
| 0x477c88 | `g/extension/passwords` |

**Capability note:** wallet mnemonic theft - the payload scans collected extension/browser data for 12-24 word BIP39 mnemonics and groups them by confidence.

> Scheme comparison correction (2026-12-17): splitmix64 constants `0x7f4a7c15` and `0x9e3779b9` are present in the payload - the "anti-tamper churn" inside decoders (`DAT_0048f7xx`/`DAT_0048fbxx` updates) is splitmix64-style key mixing, part of the string cipher described by Gen Digital, not pure noise. Conversely, `0x7FFFFF00` at `0x443241` is `and edi, 0x7FFFFF00` (allocation size masking) - the article's 2 GB ESP stack trick is NOT confirmed in this sample.

> Headless launch confirmed (2026-12-17): blob `0x484a54` (`" -headless -no"`) is referenced in `FUN_00430d69`, called twice from the Firefox collector `FUN_004301d6` - i.e. Firefox is launched headless (`-headless -no-remote` style) to read locked profile databases. The earlier negative scan ("--headless is not Chrome/Edge") remains true for Chrome/Edge but the headless launch exists for Firefox. FUN_004301d6's string set: `\cookies.sqlite`, `\logins.json`, `\key4.db`, `\places.sqlite`, `cookies.sqlite`, `logins.json`, `places.sqlite`, `formhistory.sqlite`, `cert9.db`, `\profiles.ini`, `\??\` x2.

> Walker exclude list extracted (2026-12-17): learned all 75 helper transforms from the inventory, then scanned the token region `0x411e00-0x413800`. 43 tokens recovered: `dll sys drv cpl com ax appx cmd ps1 js wsh wsc ilk map o a class jar iso vhd vhdx esd tmp bak crdownload partial etl dmp url cur ani otf woff woff2 mp3 avi mov mkv flv tif scss pyo manifest`. Semantics: excludes executables, disk images, temp/partial, media, fonts and dev artifacts - everything else (documents, DBs, configs) is fair game. Documented count is 99; the remainder likely lives outside this region.

> Screenshot branch confirmed (2026-12-17): inside `FUN_00411db8`, the BMP staging path builds `g/screen/screen.bmp` (blob `0x47454c`, seed `0xd41b8a93`), ZIP-adds (`FUN_00454d50`), finalizes (`FUN_004550b8`) and pushes through the shared upload sink `FUN_0043bd6f` (same sink as Firefox/Steam/BIP39 paths), then releases the ring entry (`FUN_004549de`).

> Whole-code sweep with all 75 learned helpers (2026-12-17): 196 strings decoded, 54 new beyond the inventory. Highlights: Chromium launch flags (`--type=`, `--renderer-sub-type=extension`, `--utility-sub-type=service_worker`, `extension.mojom.ServiceWorker`, `\\user data\\`), HTTP methods (`PUT TRACE OPTIONS CONNECT`, `HTTP/1.1`), OS ladder (`Windows 7`, `Windows Server 2025`, `Unknown Processor`), `lsass.exe`, `win32u.dll`, `sspicli.dll`, `llm.irongatepfs.cc`, `leveldb\\`, zero GUID, `MachineUserConfigStore`, `g/extension/seeds`, `\profiles.ini`. Script: `%TEMP%\opencode\exclude_list_extract2.py`.

> String-to-function connections (2026-12-17): `FUN_0043143e` <- `--type=`, `--renderer-sub-type=extension`, `--utility-sub-type=service_worker` (Chromium launch cmdline); `FUN_004103c5` <- `leveldb\`, `localstate.key` (Chromium storage collection); `FUN_0040f9dc` <- `Cryptography`, `MachineGuid` (host identity - the function shadow-patched in emulation); `FUN_00423f7c` <- `COMPUTERNAME=`, `USERDOMAIN=`; `FUN_0045d61e` <- `Windows 7`, `Windows Server 2025` (OS ladder); `FUN_0045dc76` <- `Unknown Processor`; `FUN_0040c80a` <- `Transfer-Encoding`; `FUN_0040d416` <- `Connection`; `FUN_0040aed4` <- `sspicli.dll`; `FUN_0040f793` <- `Tcpip\Parameters`; `FUN_0043202b` <- `win32u.dll`; `FUN_0043e0b5` <- `\user data\`; `FUN_0043fa5c` <- `lsass.exe`; `HTTP/1.1` sits in still-unanalyzed code.

> Trace of the Chromium launch flags (2026-12-17): `FUN_0043143e` has a single caller, `FUN_004163b9`, which takes a type-4 input, allocates a `0x784`-byte record, fills the launch pieces, processes it (`FUN_0045c806`), checks the count field at `+0x780` and calls `FUN_00415843` (seed/BIP39 harvester). The extension/service-worker browser launch therefore feeds the wallet-seed harvesting pipeline.

> Cluster 2 trace (2026-12-17): `FUN_004103c5` (`leveldb\`, `localstate.key`) is called twice from the Chromium profile orchestrator `FUN_004101d8` - it normalizes the profile path, appends `leveldb\`, walks entries and packages the Local State key as `localstate.key` (matches P-14).

> Cluster 3 trace (2026-12-17): `FUN_0040f9dc` builds `\Registry\Machine\SOFTWARE\Microsoft\Cryptography` + `MachineGuid` (+ `FallbackGUID` on failure), converts to wide strings and reads the value via native registry syscalls (`0x4513d1` open, `0x451677` query), returning the GUID string (P-12). This is the function whose return address was shadow-patched during emulation.

> Cluster 4 trace (2026-12-17): `FUN_0045d61e` maps the OS version to a friendly name, lazily decoding: `Windows 11`, `Windows Server 2025`, `Windows Server 2022`, `Windows Server 2016`, `Windows 8.1`, `Windows Server 2012 R2`, `Windows 8`, `Windows Server 2012`, `Windows 7`, `Windows Server 2003`, `Unknown Windows version`.

> Cluster 5 trace (2026-12-17): `FUN_00423f7c` = victim-ID generator: custom FNV-1a (`0x811c9dc5` basis, prime `0x01000193`, extra xorshift-13 per step, lowercased letters) over the *values* of `COMPUTERNAME`, `USERDOMAIN`, `USERNAME`, `USERPROFILE` (resolved via the PEB env lookup `FUN_00439784`); encoded as 6 base-36 chars + 10 random chars = 16-char victim ID. `FUN_004240f1` is the hash step.

> Cluster 6 trace (2026-12-17): `FUN_0043202b` resolves `user32.dll` (`0x47a990`) and `win32u.dll` (`0x47a9d0`) exports via the hash lookup `FUN_00432d92` into a `0x54`-byte struct - user-mode GUI/input layer, anti-hook style resolution (win32u is the user-mode front of win32k) and the GDI layer the screenshot code relies on.

> Clusters 7-10 traces (2026-12-17): `FUN_0043e0b5` decodes `\user data\` (`0x4876fc`), lowercases input and matches - Chromium `User Data` directory locator. `FUN_0043fa5c` (29 KB orchestrator) compares enumerated process paths against `lsass.exe` (`0x48787c`) among others - process-name matcher, no dumping APIs evidenced. `FUN_0040aed4` builds `sspicli.dll` (`0x470794`) as a UNICODE_STRING-style structure and calls a resolved loader routine - SSPI/TLS setup. `FUN_0040f793` builds `\Registry\Machine\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` (`0x471250`) + `Domain` (`0x471298`) - network/domain discovery.

> One-by-one investigation complete: all 13 string clusters from the function map are traced and logged.

> ABE pattern confirmed statically (2026-12-17): `FUN_0042a95f` builds the 20-byte Remus/Lumma-derived ABE signature (`48 8D 05 00 00 00 00 48 89 01 48 8B 02 48 89 41 00 48 8D 41`) byte by byte, copies it into the scan context (`+0x1f70`), stores wildcard mask `0xEFF87` at `+0x1f84` and length `0x14` at `+0x1f88`, then starts the scan. The image-base clamp (`cmp eax,0x400000; cmovae`) appears at `0x42a3a6`. This upgrades the ABE-bypass evidence: the pattern/mask machinery EXISTS in this build; only the browser-side execution (section mapping, PoolParty) remains unproven.

> ABE context layout (2026-12-17): `+0x1f58` local; `+0x1f60..+0x1f6c` = `param_14..param_17` (caller-supplied: candidate native/crypto function pointers, Local State path, v20 key address per the writeup); `+0x1f70` = pattern; `+0x1f84` = mask; `+0x1f88` = length; `+0x1fb4..+0x1fc0` = scan-output locals.

> ABE algorithm demonstrated in isolation (2026-12-17, proven-by-simulation): fake chrome.dll region with a planted `os_crypt_async::Encryptor` vftable `lea`. The `lea` was resolved by real x64 Unicorn execution (RAX = vftable), the masked pattern scan (mask `0xEFF87`) found exactly the one code site, the second scan found the class instance holding the vftable pointer, and the `v20`-tagged key entry was read from it. Log: `ghidra-scripts\abe_scan_demo_log.txt`. Caveat: reconstruction of the documented algorithm on fake data, not the malware's own code path.

> Wrapper naming (2026-12-17): `0x451210` -> slot `0x4a815c` = **NtDeviceIoControlFile** (README earlier guessed NtClose; this is the AFD I/O primitive). `0x451294` (slot `0x4a81c0`) and `0x451772` (slot `0x4a8194`) remain unnamed.

> Exclude-list completion (2026-12-17): scanning `0x413800-0x416000` found only 4 unrelated fragments (`p`, `root`, `*`, `lnk`) - no further exclude extensions. Total recovered: 43 unique tokens in the documented region; the documented 99 likely counts duplicate forms or entries built differently. Further recovery needs new anchors.

> XOR table dump (2026-12-17): located by XOR-encoded known plaintext. `0x5A` table at VA `0x483F51` (file 0x82f51): `logins`, `SQLite format 3`, `"password":"`, `"passwordValue":"`, `password(s)`, field-type tokens (`boolean`..`fieldtype`), `chrome-extension://`. Adjacent `0x4D` table: `BOUND`, `ENCRYPTED` x2. Reproduces README section 11.1 independently.

> FUN_004253b2 blob set decoded (22/22): `opera.exe`, `\??\` prefix, `\Network\Cookies`, `\Cookies`, `\Login Data`, `\Login Data For Account`, `\Web Data`, `\History` and every `-wal` sidecar. Confirms the Chromium store collector. Note: `opera.exe` is an embedded vendor string (earlier docs said no vendor string exists in the image).

> Bulk string sweep v2 (2026-12-17): capstone scan of .text immediates; each string-blob pointer paired with the next three immediates, all 8 transforms tried. 369 candidates -> 185 unique strings: 71 match the inventory, 42 conflicts (transform ambiguity - inventory is authoritative, validated by end alignment), 72 recovered beyond the inventory. Notable recoveries: `Profile 19`, `Profile 20`, ` -headless -no`, `User-Agent`, `keep-alive`, `gzip`, `Connection`, `no-cache`, `text/html,appli`, `POST`, `DELETE`, `\Documents`, `-journal`, `vmdk`, `.lnk`, `.ps1`, `opera.exe`, `user32.dll`, multiple `\??\` prefixes. Implications: the 20-profile bound and headless-browser flags are present in the image (earlier conclusions said Profile 18 max and no headless Chrome/Edge). Script: `%TEMP%\opencode\bulk_string_sweep2.py`.
> Sweep v3 (decoder-aware, zero-terminated): scans forward for the actual decoder call at each blob reference and decodes until the string terminator. Result: 122 decoder-aware strings, 71/72 inventory matches, **1 conflict** (0x4780c8), 50 new. Additional recoveries: `\storage\default`, `\moz-extension+++`, `\formhistory.sqlite`, `bcryptprimitives.dll`, `\AppData`, `\Roaming\`, `\Local\`, `\Login Data`, `TEMP=`, `Windows 8`, `.cmd`, `.dll`, `.ps1`, `\??\UNC\`. Both pipelines now agree essentially completely. Script: `%TEMP%\opencode\bulk_string_sweep3.py`.

> External corroboration: the QuadShoota writeup (fake GTA VI repack, 2026-12-06, `quadshoota.github.io/fake-gta6-repack-malware/`) documents the same stealer version (`4.6.7-alpha1`, same disguise, 707,072 B, same C2 set) from another campaign. It reports a 64-bit browser module (not found in our copy), headless browser launching, up-to-20 Chromium profiles and config-driven Desktop/Documents grabbing. Hashes differ per build. Treat as external report, not artifact evidence.

---

## 2026-12-17 13:30 - Upload enqueue (chain complete)

**Function**
- `FUN_0043d2bb` @ `0x43d2bb` - upload enqueue: validates size/buffer, hashes buffer + entry name for dedupe (`FUN_0043b83b`, `FUN_0041d4eb`, `FUN_0043c4a8`), allocates a `0x2c`-byte request node (`[0]` host string copied from `DAT_004c4b24`, `[1]` URL path copy, `[2]` socket/target handle, `[3]` length, `[4]/[5]` metadata lengths), and appends it to the sender linked list (`DAT_004c4c68` head / `DAT_004c4c6c` tail).

**Chain status:** collect -> parse -> stage -> enqueue -> AFD send is fully mapped in Ghidra.

---

## 2026-12-17 14:00 - AFD send worker + request node init

**Functions**
- `FUN_0043d75a` @ `0x43d75a` - request-node init: interlocked monotonic request ID (`DAT_004c7d14`), zeroed result slot `+0x20`, event `+0x24`, field `+0x28`.
- `FUN_0043af80` @ `0x43af80` - one-shot AFD send worker: performs the send (`FUN_00451772` = `NtDeviceIoControlFile` wrapper), writes the result into the node's `+0x20` slot, and signals the completion event (`FUN_0045136a` = `NtSetEvent`) when attached. Returns 0 on success.
- `FUN_00407169` @ `0x407169` - trivial guard returning 1.

**Upload pipeline (complete):** `FUN_0043d2bb` enqueue -> `FUN_0043d75a` assign ID -> `FUN_0043af80` AFD send + event -> ring consumer (`FUN_0044d42d`) -> ZIP (`FUN_00454d50`/`FUN_004550b8`).

---

## 2026-12-17 14:30 - Inbound TLS/HTTP path

**Functions**
- `FUN_0040b766` @ `0x40b766` - Schannel receive/decrypt: reads the TLS record (5-byte header, length < 0x4e21), calls the `DecryptMessage` SSPI pointer (`DAT_004ab2d0`), handles `SEC_E_INCOMPLETE_MESSAGE` / continue-needed, copies plaintext buffers out.
- `FUN_0040b91e` @ `0x40b91e` - HTTP response parser: zeroes the response context fields (`+0x50..0x6f`), locates the header terminator, parses the status line.
- `FUN_0040c80a` @ `0x40c80a` - header block processor: matches header names against its table (e.g. `Domain` blob `0x470994`), sets flags consumed by the response extractor.

Matches README §36 inbound handling notes.

---

## 2026-12-17 15:00 - Per-run key schedule

**Function**
- `FUN_00447c20` @ `0x447c20` - per-run traffic key schedule (23 params, 53,624-char decompile). References `_DAT_7ffe0330` (KUSER_SHARED_DATA, volatile) and slots `0x4ca924..0x4ca9cc`.
  - `F(i) = FUN_00446717(0x7387bc8f, per-run ctx, i)` (keyed hash, static seed `0x7387bc8f`).
  - `0x4ca92c = KSH`
  - `0x4ca924 = F(1) + (F(0) ^ KSH)`
  - `0x4ca928 = F(2) ^ ((KSH << 23) | (KSH >> 9))`
  - `0x4ca930 = (KSH*0x17 + 0xb) ^ (0x4ca928 + 0x4ca924)`
  - `0x4ca984..0x4ca9cc` = further `F(i)` mixes with the previous slots.
  - Anti-tamper decoy write at entry (`[ebx+0x8116a55c]`).

Confirms README §11.2: traffic keys regenerate every execution, so C2 crypto cannot be reproduced from static artifacts alone.

---

## 2026-12-17 15:30 - VM dispatch table decoded (static limit reached)

`FUN_0040f4bd` @ `0x40f4bd` = handler-table resolver: `entry = [encoded_table + op*4]`; `offset = ~((entry & 0x3fff0000) | ((entry & 0xffff) ^ (entry >> 16))) * 4 + op*4`; `handler = [runtime_table + offset] + 0x9523394`.

Decoding all 32 entries at `0x470f20` from the file:
- entries look like `0x560cada0, 0x560cada6, 0x560cada5, 0x560cadbb, ...`
- computed offsets: 32 unique values in `0xa7cc1104..0xa7cc1234` (0x130-byte span, ~38 dword slots).

Interpretation: a genuine 32-opcode dispatch, one distinct handler slot per opcode. The runtime table (`0xe593688 + ...`) is populated at execution time - handler identities and record grammar remain unknown statically (consistent with `tasking_map.json`).

**Next lever:** `Search -> For Scalars -> 0xe593688` in CodeBrowser to locate the table initializer. If it sources values from the inbound response path, the VM is server-driven and grammar recovery requires a live response capture (their c2sim7 dump had all slots zero).

**Follow-up (same day):** scalar hit `0x40e5a0` decompiled -> `FUN_0040e5a0`: second table consumer, `call *(table[op] + param_1)` with table at `param_2 + 0xe593688`. No xrefs to it (reached via obfuscated jump tables only). No initializer found. **VM grammar: static limit reached** - matches `tasking_map.json` UNKNOWN entries; further progress requires the dynamic (emulator with runtime init) path, not the decompiler.

---

## 2026-12-17 16:00 - Geofencing / locale check

Question: geofencing, e.g. via `GetKeyboardLayout`?

- `GetKeyboardLayout` appears only in the API-name inventory: `apiname_map.json` -> `evidenced: false`, `locations: []`. No `ukraine`/`keyboard` strings anywhere in the artifacts.
- Family reference (eSentire, Amatera 4.0.2 C++ build) *does* implement a Ukraine keyboard-layout geofence (`mw_has_ukraine_keyboard_layout`, checks low byte `0x22`) - different build from this Rust payload; already noted as unmatched in `AMATERA_CAPABILITY_TICKLIST.md`.
- This variant does query locale: `FUN_00425148` @ `0x425148` (264 B) calls `NtQueryInstallUILanguage` (`0x451241`) and `NtQueryDefaultLocale` (`0x4512f2`), passes the values to a resolved API and returns them via out-pointers. No country comparison in the function.

**Verdict:** no geofencing evidence in this variant; locale/language queries exist (checklist 5.13 stays partial). Absence is not proof - region logic could be config-driven at runtime.

---

## 2026-12-17 16:30 - Full capability consolidation

- `FUN_00411db8` @ `0x411db8` (13,833 B, heavily flattened) contains the screenshot staging strings `g/screen/screen.bmp` (`0x414857`) and `g/screen/screen.jpg` (`0x415377`) - it is the screenshot/file collection orchestrator. (P-22 capture chain was already confirmed in the repo; this anchors the staging side in Ghidra.)
- Reviewed `CAPABILITY_REPORT.md` end-to-end (49-entry catalogue: 42 confirmed / 4 partial / 2 unknown / 1 confirmed-none). The complete behavior inventory lives there; this log records only the Ghidra-session level confirmations.
- Geofencing: `GetKeyboardLayout` inventory-only (`evidenced: false`), no Ukraine/keyboard strings; locale queries only (`FUN_00425148`).

---

## 2026-12-17 17:00 - Screenshot sequence

`0x413993` is a state inside `FUN_00411db8` (102,931-char decompile), not a separate function. Marker mining of the decompile confirms the capture call:

- `BitBlt(hdcSrc, 0, 0, w, h, hdcDst, 0, 0, 0x40cc0020)` - `SRCCOPY | CAPTUREBLT` (captures layered windows/overlays), with fallback `0xcc0020` = plain `SRCCOPY` when the first call fails.

Sequence (per P-22, now Ghidra-anchored at the BitBlt site):
1. screen DC (`GetDC(NULL)`), device caps for dimensions
2. compatible DC + bitmap, select into it
3. `BitBlt` capture (CAPTUREBLT preferred, SRCCOPY fallback)
4. BMP branch: `BM` header + `BITMAPINFOHEADER` + `GetDIBits`
5. JPEG branch: GDI+ (`GdipCreateBitmapFromGdiDib`, `GdipSaveImageToStream`, encoder CLSID `557cf401-1a04-11d3-9a73-0000f81ef32e`)
6. ZIP-add as fixed `g/screen/screen.bmp` / `g/screen/screen.jpg`, finalize, upload

**Open:** the trigger. `FUN_00411db8` has no static caller in the task path, so the task ID / function-table entry that reaches this state is unresolved (same as repo P-22).

---

## 2026-12-17 17:40 - Keylogging dig (hash route, unresolved)

Goal: locate keyboard APIs despite hash-based resolution.

- `FUN_00407f70` @ `0x407f70` = multiply-rotate-XOR hash, 6 operation orders (variants 0-5). Decoded constants: case-fold `+0x20` for A-Z, stride 1, start 0, case bounds `0x41..0x5a`, rotate amount `0x20` (identity in the 32-bit model).
- `0xb74590f8` is a **module-lookup** hash consumed by `FUN_004082f0` (per TODO.md), not an API hash.
- Parameter sweep across the descriptor region (`0x471000-0x473000`) over permutations `(seed, mult, xor, variant)` for module names kernel32/ntdll/user32/advapi32: **no match** - parameterization remains ambiguous (consistent with the repo's variant note).
- `analysis/emu/crack_hash.py` implements the *loader's* CRC-style hash (`POLY 0xde31b805`, init `0xf38e2509`), not this payload hash.
- Keylogging evidence: none. All keyboard API names remain inventory-only (`apiname_map.json` `evidenced: false`). Live confirmation would come from Sysmon hook/remote-thread activity if the sample ever runs.

---

## 2026-12-17 18:00 - 11.11 upload-volume dig

- `Content-Length` (`0x40bd31`), `Transfer-Encoding` (`0x40bd83`) and `chunked` (`0x40bdea`) all live inside `FUN_0040b91e` (22,227 chars) - the HTTP request framer + response parser + TLS record layer.
- `Host` (`0x40d47e`) -> `FUN_0040d416`; `close` (`0x40ec8d`) -> `FUN_0040e8ac`; `close` (`0x434217`) -> `FUN_00433dfb` (URL builder).
- **Verdict:** both fixed-length (`Content-Length`) and chunked framing are supported; the actual transfer volume equals the runtime ZIP size(s), so no static bound exists. 11.11 stays `[?]` - it needs an upload capture, not more decompilation.

---

## 2026-12-17 18:20 - Heaven's Gate / x64 syscalls, static feasibility

- `FUN_004517a9` @ `0x4517a9` (NtCreateFile wrapper) decompiles to a single indirect call: `(*_DAT_004a81bc)()` - a runtime-populated door pointer. All `0x451xxx` stubs share this shape (per README §35: `eax = [ssn] ^ [mask]; jmp [door]`).
- Consequence: the actual 32->64-bit transition (`push 0x33; retf` via `WOW32Reserved -> 0x7FFE0300`) executes in WOW64 system code, **not** in the payload image. There is no x64 stub inside `pool_decoded.bin` to carve - consistent with "no x64 module found".
- The explicit Heaven's Gate code lives in the **loader** (`libvlc.dll`, `fs:[0xC0]`), already documented in README §10.4.
- Static limit on the payload side: the SSN table pass (49/56 slots named) is as far as the payload goes; the rest is runtime.

---

## 2026-12-17 18:40 - Persistence / registry

- **Artifact verdict (repo, unchanged):** no persistence mechanism - Run/RunOnce, Startup, tasks, services, WMI, COM, DLL-based all confirmed-none (checklist section 10 = 0/20). Registry access is read-only: open/enumerate/query/close; no `RegSetValueEx*`, `RegCreateKey*`, `NtSetValueKey`, `NtCreateKey` in any malware-derived artifact (write-capable names exist only in generic API corpora). Caveat: runtime-resolved APIs make this evidence, not proof.
- **Ghidra session:** registry reads seen through path strings (Steam `InstallPath`, Cryptography, CentralProcessor, CurrentVersion, Tcpip\Parameters, App Paths); resolved native slots contain no registry-write identities.
- **Host check:** autostart values are clean - only legitimate apps (Le Chat, Proton VPN, Edge autolaunch, SecurityHealth).
- **Going forward:** Sysmon registry events (12/13/14) on autostart keys would catch any persistence attempt if the sample ever runs.

---

## 2026-12-17 19:00 - Unicorn emulation run (emu38, offline)

- Ran `analysis/emu/emu38.py` (Unicorn 2.1.4, capstone 5.0.7). All Windows APIs are Python stubs: no real network, no host process execution. Verified before running: no subprocess/os.system, no real sockets; only emulator memory dumps written to `C:\tmp`.
- Output: bootstrap at `0x47bbc` executed - hash init, `[MODHUNT]` ntdll matched, `[NTSCAN]`/`[SSNPARSE]` stub scanning, and the Heaven's Gate gate `[GATE2] TEB64+0xc0 -> 0x76000000`.
- Stopped after 94 API calls: `UC_ERR_FETCH_UNMAPPED` at `eip=0x2fff3c` (stack top), `esp=0x27f744`; last legit blocks in `0x44d8xx-0x44d9xx`.
- Interpretation: reproduces the documented wall (control flow into unmapped stack before runtime init). Next cheap experiments: (a) raise harness stack size, (b) log the last CALL before the fault.

**Follow-up - last-call trace (same day):** instrumented copy `emu38_lastcall.py` (original untouched) logs every `call` target via the block hook. Result:
- last chain: `0x44d8f8 -> 0x44d90a` (anti-tamper mixer `DAT_004c27a4 = a ^ b`), after `0x44d8c1 -> 0x451294` (syscall wrapper) and module-resolver activity (`0x4082f0`, `0x4088e2`, `0x46e710`).
- API log tail: `[NTVERDICT] ecx=0x38 (need 0x38)`, `[INIT] 0x4029cd(ntdll) -> 0x1`, `[INIT] 0x4420d7 -> ecx=0x0 [0x4a8230]=0x0`.
- Interpretation: reaches the runtime-init boundary (slot write at `0x4420d7`), then transfers through an uninitialized/resolved pointer into zero-filled stack memory. Fault is either the decoy path or a harness stub mismatch - not decidable without deeper harness work. No host impact (stubs only).

**Follow-up 2 - gate/stack instrumentation (same day):**
- Added ESP logging to `[GATE2]`/`[GATE3]` and a stack dump at fault in `emu38_lastcall.py`.
- Result: `GATE3` (x64 syscall modeling) **never fired**; `GATE2` fired 3x from init code (`ret=0x4027c9/d0/d7`, `esp_in=0x27f6dc`).
- Stack at fault (`esp=0x27f744`): `[0x0027fffc, 0x00447e41, 0x0027f850, 0 ...]` - the consumed return address was a **stack pointer** (`0x27fffc`).
- Verdict: not a 32->64 trampoline stack imbalance. The transfer into the stack is the payload's own anti-tamper/decoy redirect (return-to-stack trick), i.e., the documented intentional wall. Harness gate modeling is exonerated for the observed path.

**Follow-up 3 - exact exit trigger (same day):**
- Recorded code->stack transitions: **`RET` at `0x44d909` -> `0x27f850`** (stack), `esp=0x27f744`.
- Listing around it: `FUN_0044d59c` epilogue `ADD ESP,0x2dc; POP ESI/EDI/EBX/EBP; RET` - a *normal* epilogue with a **clobbered return address**.
- `FUN_0044d59c` validates: PEB+2 (`BeingDebugged`), PEB+0x68 (`NtGlobalFlag`), ProcessParameters+0x44, and return values of a runtime-resolved API; mismatch paths call the mixers `FUN_0044d915`/`FUN_0044d90a`.
- Conclusion: the anti-tamper check fails in the emulated environment and **deliberately returns into the stack** (self-poisoned return address). This is intentional anti-analysis design, matching the documented decoy behavior - not a harness limitation.

**Follow-up 4 - patch attempt and stub audit (same day):**
- Patched the harness copy to skip `FUN_0044d59c` (`[PATCH] skip anti-tamper FUN_0044d59c, ret=0x447e41`). Execution continued, but diverged later (`esp=0x20`, eip in stack) - the payload has more than one integrity gadget.
- Audited the API-stub layer: added `[UNKNOWN-STUB]` (execution at unregistered API_BASE address) and `[NO-ARGC]` (dispatch with default argcount 0) logging. Re-run: **zero hits of either** - every touched stub is registered with correct arg counts. The stub-mismatch hypothesis is disproven.
- Remaining suspects: the anti-tamper's own deliberate stack manipulation, or the harness's manual `esp += 0x20` at the `0x44ae0c` VEH redirect. Concluded: patching in an emulator is whack-a-mole; a clean dynamic run needs a real debugger session in the isolated VM.

---

## 2026-12-17 19:30 - Anti-VM mapping attempt (Ghidra)

- `apiname_map.json`: anti-VM APIs (GetSystemFirmwareTable, EnumSystemFirmwareTables, NtQuerySystemInformation, GetFileAttributesW, RegEnumKeyExW, NtQueryInformationProcess) are all `evidenced: false` with no locations - hash-resolved by design. Only `GetTickCount` (native slot `0x4cf034`) and `QueryPerformanceCounter` (loader IAT) are located.
- Init region `0x402400-0x402e00` sweep: only decoder variants (`FUN_004023b9` = another add-xor decoder) + the PRNG `FUN_00402393`; no anti-VM orchestrator function is defined.
- Anti-analysis mapped in this session instead: anti-debug checks in `FUN_0044d59c` (BeingDebugged, NtGlobalFlag at PEB+0x68, ProcessParameters+0x44, API-return validation), Heaven's Gate gate pair (`0x46e760` / `0x46e29d`), pervasive PRNG churn/decoy writes.
- Conclusion: anti-VM (PCI enum, firmware tables, CPUID/sgdt) has no static anchor in the program; the repo's P-07 evidence is emulation-derived and cannot be extended from decompiled code in this build.

---

## 2026-12-17 20:00 - Emulation patch campaign (stopped)

- Added an OFFRAILS guard (stop when EIP leaves image/stack/heap/fake-modules/API space) to `emu38_lastcall.py`.
- Iteration 2 (with `FUN_0044d59c` skipped): `[OFFRAILS] from 0x40fce4 -> 0x18 esp=0x27f684`. `0x40fce4` is the `RET` of `FUN_0040f9dc`'s epilogue (`ADD ESP,0x44; POP ESI/EDI/EBX/EBP; RET`) - a second clobbered return slot (value `0x18`).
- Pattern: multiple checkpoints poison/overwrite return addresses on failure. Patching one site only reveals the next.
- Decision: stop the patch campaign. Next step for a clean dynamic run is live debugging in the isolated VM, not harness patching.

**Iteration 3 (same day):** patched the next write fault at `0x43a92e` by mapping the target page on demand. Result: first map succeeded (`0xa01b0000`), but the site loops, writing through garbage (`eax=0xa01bac90`) - hundreds of thousands of retries, same fatal write. The patch was reverted. This confirms the run is past meaningful code: fabricating runtime state only feeds a runaway. Emulation campaign closed; the harness copy keeps the two clean fixes (`FUN_0044d59c` skip, `FUN_0040f9dc` shadow-stack return).





























