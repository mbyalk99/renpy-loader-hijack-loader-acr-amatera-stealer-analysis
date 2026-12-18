# Amatera 4.6.7-alpha1 — the stealer hiding inside VLC

> ⚠️ Defensive research only. This malware was never run — everything below comes from
> offline analysis (reading code, emulation with the network switched off).
> Full byte-level evidence, addresses, hashes and IOC tables live in
> [`references.txt`](references.txt). How to use this folder: [`TUTORIAL.txt`](TUTORIAL.txt).

> **What's upgraded in this variant:** versus the older C++ Amatera builds (4.0.2 / 4.3.3),
> 4.6.7-alpha1 appears to be a **separately-built Rust stealer in the same cluster, with
> hardened delivery and theft** — authenticated encrypted config, direct-syscall tricks
> hidden behind hashed/string layers, a payload decoder cryptographically locked to the
> genuine VLC file, plus headless-Firefox reading, BIP39 seed-phrase harvesting,
> Cursor/Steam theft and an App-Bound-encryption bypass toolkit — while dropping the old
> XTEA/ECDH C2, geofences and desktop-messenger parsers.
> *(Rust-built: probable from runtime traces, not fingerprint-proven; “rewrite of Amatera” lineage is assessed, not proven — see `references.txt` §8.)*

---

## The short story

A fake game installer drops a trojanized copy of VLC media player into a temp folder.
VLC itself is genuine and still works — but the `libvlc.dll` it loads is fake.
That fake DLL quietly unpacks a second program (the stealer) and runs it inside VLC's
memory. The stealer then collects passwords, cookies, tokens, crypto seed phrases,
files and screenshots, zips them up in memory, and sends them to its control server.

Nothing is saved as a stealer file on disk, and nothing stays behind after VLC closes
— there is **no persistence** (no run keys, services or scheduled tasks).

## How it gets in

1. **The lure** — a cracked-game archive (“Football Manager 27” repack). Running its
   `Setup.exe` starts a repacked Ren'Py game engine with a malicious script inside.
2. **The dropper** — the script checks for virtual machines (BIOS strings), phones home
   with the PC's MAC address, then unpacks four VLC files into a random temp folder,
   strips the “downloaded file” warning from each, and launches VLC detached so
   closing the installer doesn't stop it.
3. **The swap** — genuine `vlc.exe` loads `libvlc.dll` by name and gets the fake one.
   The fake forwards almost all of VLC's functions to the renamed genuine library
   (`libvlcdatutosi.dll`), so the player behaves normally while the payload runs.

## The VLC trick (Stage 2)

When VLC first uses the library, the fake DLL wakes up once and:

- checks it's really running inside VLC on a real machine (anti-VM / anti-debug gates),
- decrypts its configuration (proper AES-GCM this time, not a toy XOR),
- assembles its hidden payload from dozens of scattered chunks and decodes it —
  refusing to work if someone swaps the genuine VLC file (anti-tamper lock),
- copies the stealer into VLC's memory and runs it there. No stealer file ever
  touches the disk.

## Once inside (Stage 3 stealer)

Disguised as a Realtek audio service (`RtkAudioService.exe`). It collects:

- **Browsers** — saved passwords, cookies, history, autofill/payment data and
  extension storage from Chrome-family browsers and Firefox (Firefox is even launched
  headless to read its locked databases).
- **Logged-in web sessions** — because whole browser storage folders are copied,
  sessions for web services such as Discord web and Telegram Web ride along.
  (The desktop apps themselves are *not* targeted.)
- **Work tools** — Cursor/VS Code login tokens from its local database, and Steam
  account data.
- **Crypto seed phrases** — the complete BIP39 wordlist is built in; it scans
  collected data for 12–24-word recovery phrases and sorts them into
  verified / unverified / password buckets.
- **Files** — a recursive grabber that takes documents, databases and configs,
  skipping junk like executables, disk images and media.
- **Screenshots** — full-screen capture including layered/overlay windows
  (Windows GDI `BitBlt` with `CAPTUREBLT`, plain-copy fallback). It saves
  either a hand-built BMP or a JPEG via the GDI+ encoder, under fixed names
  (`g/screen/screen.bmp` / `.jpg`) inside the upload zip. The capture code is
  fully mapped; only the task trigger that calls it is still unresolved.
- **Machine fingerprint** — OS, CPU, machine GUID, user/host/environment names,
  rolled into a short victim ID.

It also carries a small command toolkit (run a program, open a hidden console,
run PowerShell, install an MSI, load a DLL) and a loader that can inject a
downloaded blob into a suspended `dllhost.exe` via APC.

## Cross-process injection — getting into Chromium for the App-Bound key

Newer Chrome protects saved passwords with App-Bound Encryption: the real
decryption key (`v20`) only exists inside the still-running 64-bit browser.
This variant carries machinery built to reach into that browser process:

1. **Launch the browser the right way** — it builds Chromium launch flags for
   extension / service-worker processes (`--renderer-sub-type=extension`, …)
   and feeds that launch into its wallet-seed harvesting pipeline.
2. **Find the crypto object in memory** — it scans the browser's `chrome.dll`
   for a 20-byte code pattern (with wildcards) that points to the
   `os_crypt_async::Encryptor` vftable, then finds the live instance holding
   that vtable and reads its `v20`-tagged key entry.
3. **Cross the process boundary** — section mapping plus 64-bit syscall
   trampolines (memory read/write, allocate, map-view, IO-completion) are the
   toolkit for executing inside the other process; the same create-suspended +
   section-map + APC mechanics are fully proven in code for its `dllhost.exe`
   injector. The scan pattern itself exists in the binary; the in-browser
   execution steps are built at runtime, so that final hop is annotated/inferred
   rather than statically proven (detail in `references.txt` §6).

## How it phones home

- Talks to the network through raw Windows internals — no normal socket library.
- Resolves its control server itself by DNS-over-HTTPS, connecting **directly**
  to Google/Cloudflare resolver addresses instead of using Windows DNS.
  Traffic uses **port 443** (HTTPS); its download helper picks port 443 for
  secure fetches and falls back to port 80 otherwise.
- Uses proper TLS (Schannel). The check-in is a bare `GET /` with no User-Agent;
  stolen data goes up as chunked uploads of in-memory ZIP archives.
- The live server address was never recovered — only domain seeds in the code.

## Control-server domains found in the code

Defanged for safety — hunt/block these, but don't contact them:

- **`llm[.]irongatepfs[.]cc`** — decoded directly from the payload (used in its encrypted-connection setup). This is the one firm domain seed.
- **`audit[.]zenlinkrtu[.]cc`** — also decoded from the payload's address table and wired up as its default active host. Worth blocking/hunting, though the captured test traffic used stand-in values, so its exact live role is unconfirmed.
- *(Also in the same table: `typekit[.]net` — a real public font-service domain the code uses as a fallback when parsing a host. Listed for completeness; treat as a lead, not a confirmed control server.)*

## Its disguises

- **Loader** pretends to be VLC (copied version info, forwarded exports) — only
  the missing signature gives it away.
- **Payload** pretends to be Realtek audio software, with fake audio log lines
  planted for anyone who strings-dumps it.
- Its real entry point is replaced with a decoy outside the image, its imports are
  wiped, and a maze of anti-debug traps fires before the real code initializes.

## What it is not

Not ransomware, not a keylogger, no webcam/mic theft, no UAC bypass,
no password dumping from Windows itself, and no way found for the server to send
it new tasks — the response channel it has only wipes what it receives.

**Clipboard theft: not in this variant.** Checked three ways, all empty:
no clipboard string or API call in the decoded string layers (361-string
inventory + Dec-17 sweeps), no hit in a raw/XOR scan of payload and loader,
and clipboard APIs (`OpenClipboard` etc.) appear only in a generic candidate
name list that is never called. Clipboard strings that do exist in the bundle
belong to genuine VLC's own code. (Clipboard *sharing* mentioned in the SOC
hunt is a VM feature, not something this malware does.)
(Detailed proven/not-proven audit: [`references.txt`](references.txt).)

## If you find it on a machine

Isolate the machine, preserve logs/memory, and rebuild from clean media — this
stealer lives in memory, so “cleaning” files is not enough. Rotate everything it
could touch (browser, Microsoft/Google, Steam, Discord, Cursor, API keys, wallets)
**from a different, clean device**.

Hashes, domains, detection rules (YARA/Sigma-style) and byte-level proof:
[`references.txt`](references.txt) · [`detection/`](detection/) · [`docs/DEFENSE.md`](docs/DEFENSE.md)

## Files in this folder

| File / folder | What's in it |
|---|---|
| `README.md` | This friendly overview |
| `references.txt` | The dense byte-level report — every address, hash, IOC and proof |
| `TUTORIAL.txt` | How to use everything, what to upload to GitHub, what must stay local |
| `docs/` | Original analysis reports (capabilities, facts audit, Ghidra Dec-17 log…) |
| `detection/` | YARA rules + hash lists |
| `evidence/` | Machine-readable proof files (JSON/txt) behind the reports |
| `tools/` | Sysmon scripts, Ghidra decoders, offline verification scripts |

Full chain, capabilities and safe reproduction steps: [`references.txt`](references.txt) → [`TUTORIAL.txt`](TUTORIAL.txt).


----
Tools used: python/unicorn/capstone + AI assisted disassembly
