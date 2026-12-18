# DEFENSE - detection and response notes

Date: 2026-12-14. Derived from the analysis in `README.md` and
`analysis/emu/` (P1 C2 capture). Every signature below cites its evidence;
confidence and false-positive notes are included. Nothing here is validated
against a live sensor unless stated.

## Confirmed behavior this draws on

- The payload is a raw-AFD + Schannel HTTPS client: it opens
  `\Device\Afd\Endpoint` with `NtCreateFile` and uses the SSPI package
  "Microsoft Unified Security Protocol Provider". No `ws2_32`, WinINet or
  WinHTTP is used (`analysis/emu/c2_request_capture.json`).
- It connects **directly to public DoH resolver IPs** - `8.8.8.8`,
  `8.8.4.4` (`Host: dns.google`) and `1.1.1.1`, `1.0.0.1`
  (`Host: cloudflare-dns.com`) - and resolves its C2 domain with
  `POST /dns-query` (`Accept`/`Content-Type: application/dns-message`)
  (`c2_request_capture.json`; `analysis/emu/resolver_literal_decoder.json`).
- The C2 check-in is `GET / HTTP/1.1` with only `Host` and
  `Connection: close` (`c2_request_capture_forced.json`).
- Neither request carries a `User-Agent`.
- The loader is an unsigned `libvlc.dll` that forwards exports to
  `libvlcdatutosi.dll`, unlocks its own `.rdata`
  (`NtProtectVirtualMemory`, `PAGE_READONLY -> PAGE_READWRITE`, `+0xa7000`),
  and manual-maps a 707,072-byte PE32 stealer into `vlc.exe` at `0x4032e160`
  (`README.md` Part II).

## Network detections

### N1. Raw AFD socket from a non-browser process (high value)
Look for a process that is not a browser/OS component creating
`\Device\Afd\Endpoint` (EA `AfdOpenPacketXX`) and then performing a TLS
handshake with SSPI. This is the technique itself and does not depend on
domains or IPs.
- Evidence: `NtCreateFile` on `\Device\Afd\Endpoint` at `0x43b133`; worker
  `0x43af80` issuing `IOCTL_AFD_SEND`.
- False positives: some VPNs, game clients and EDR telemetry use raw AFD.
  Combine with N2/N3.

### N2. Direct connect to public DoH resolvers (medium-high)
Outbound connections to `8.8.8.8`, `8.8.4.4`, `1.1.1.1` or `1.0.0.1` on the
HTTPS port from a non-browser process, especially followed by a DoH-shaped
request.
- Evidence: `AFD_CONNECT` sockaddr captures (`c2_request_capture.json`).
- Caveat: these are legitimate resolvers used by many applications and by
  Chrome's own DoH. The process context is the discriminator. The captured
  port (4096) is a harness artifact, not a finding.

### N3. DoH request shape without User-Agent (high specificity)
HTTPS `POST /dns-query` with `Accept: application/dns-message` and
`Content-Type: application/dns-message` and **no `User-Agent`**, from a
non-browser process.
- Evidence: captured `EncryptMessage` plaintext (`c2_request_capture.json`).
- Browsers send a User-Agent and use different Accept shapes; this helps
  separate the malware from legitimate DoH.

### N4. Bare C2 check-in (low specificity alone)
HTTPS `GET /` carrying only `Host` and `Connection: close`, no User-Agent,
no Accept.
- Evidence: `c2_request_capture_forced.json`.
- Use only as supporting evidence; the shape is generic.

### N5. DNS of the C2 domain via DoH
The sample queries its C2 domain through DoH. Domain values in the current
artifacts are carried forward as primed input
(`PRIME_DOMAIN=control.invalid` moved both the QNAME and the Host), so treat
the specific names as leads, not proof.

## Host detections

### H1. Side-loaded VLC bundle (high)
Signed `vlc.exe`/`w83THiByz.exe` loading an **unsigned** `libvlc.dll` that
forwards exports to a renamed genuine `libvlcdatutosi.dll`.
- Evidence: `README.md` §9; export directory RVA `0x2d95a0`, 317 forwarders.
- Also: the unsigned `libvlc.dll` embeds genuine VLC 3.0.21 resource version
  metadata - version info is not trustworthy here.

### H2. Self-modifying `.rdata` in a VLC process (high)
`NtProtectVirtualMemory(CurrentProcess, libvlc.dll + 0xa7000, 0x1000,
PAGE_READONLY -> PAGE_READWRITE)`.
- Evidence: API trace (`README.md` §10.3).

### H3. Anti-analysis probes in a VLC process (medium)
PCI registry enumeration (`SYSTEM\CurrentControlSet\Enum\PCI`), firmware-table
queries, `ntdll` SSN-stub integrity checks, and the `C:\Zooec4` marker probe.
- Evidence: `analysis/emu/activity_inventory.md` §6.

### H4. Manual mapping into a VLC process (high)
Private executable memory at `0x4032e160` in `vlc.exe` with no backing file,
written then executed (`NtAllocateVirtualMemory` -> write -> protect ->
execute).
- Evidence: `README.md` §10.7.

## YARA candidates (untested)

```yara
rule worker_hash_custom_K_table {
    strings:
        $kt = { E5 05 B5 7C 6B 10 49 0D 11 06 35 5F 18 20 5E 3C }
    condition:
        uint16(0) == 0x5A4D and $kt
}

rule fragment_getter_prologue_32bit {
    strings:
        $g = { 89 C8 B9 ?? ?? ?? ?? 31 F6 }
    condition:
        uint16(0) == 0x5A4D and $g
}
```

Other stable code/data anchors from the report: `0x100ab8bc` custom `K` table,
`0x102e17a0`/`0x102e17b0` AES key buffers, `0x403c0860` PRNG state (per-run
values - not suitable as static IOCs). Prefer the structural rules above.

## What does not work

- **DNS-layer blocking of `dns.google`**: the sample connects to resolver IPs
  directly and speaks DoH, so the plaintext DNS name is never visible.
  Blocking by name will not stop it.
- **Domain blocking alone**: the C2 domain is config-driven; the values in
  the artifacts are primed input. Blocking known seeds is triage, not
  prevention.
- **User-Agent rules**: the malware sends none; detections must treat a
  missing User-Agent as a signal, not an exclusion.
- **Port 4096**: harness artifact (`[ctx+0x30]` seeded with `0x1000`), not an
  IOC.

## Response

If a match is found, isolate the host, perform a clean OS reinstall, and
rotate browser, Steam, Discord, Cursor and wallet credentials from a clean
device. Read-only triage commands are in `README.md` §22.

## Provenance

Network records: `analysis/emu/c2_request_capture*.json` (each self-identifies
its `config` and `fictions_active`). Host facts: `README.md` Parts II-V and
`analysis/emu/ANALYSIS_MAP.md`.

## Final detection set (2026-12-15)

The C2 traffic is TLS, so payload-string rules cannot see the DoH or check-in
requests. The durable signals are process context + connection targets +
raw-AFD behavior. Confidence is marked per rule.

### D1. VLC-family process connecting to public DoH resolvers (high)
Evidence [E]: AFD_CONNECT to `8.8.8.8`, `8.8.4.4`, `1.1.1.1`, `1.0.0.1`.
```yaml
title: VLC-family process connecting to public DoH resolvers
logsource: {category: network_connection, product: windows}
detection:
  dest:
    DestinationIp: ['8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1']
    DestinationPort: 443
  proc:
    Image|endswith: ['\\vlc.exe', '\\w83THiByz.exe']
  condition: dest and proc
level: high
```

### D2. Side-loaded VLC bundle (high)
Evidence [S]: unsigned `libvlc.dll` forwarding to a renamed genuine
`libvlcdatutosi.dll` next to signed `vlc.exe`.
```yaml
title: Unsigned libvlc.dll loaded next to libvlcdatutosi.dll
logsource: {category: image_load, product: windows}
detection:
  a: {ImageLoaded|endswith: '\\libvlc.dll'}
  b: {ImageLoaded|endswith: '\\libvlcdatutosi.dll'}
  condition: a or b
level: medium   # pair with signature check on libvlc.dll (unsigned)
```

### D3. Raw AFD endpoint from a non-browser process (high value, needs EDR)
No Sigma field exists for `\Device\Afd\Endpoint` creation; query the EDR for
file/object creation of `\Device\Afd\Endpoint` (EA `AfdOpenPacketXX`) by
processes that are not browsers/OS components, then correlate with D1.

### D4. Bare C2 check-in (supporting only, requires TLS breakup)
`GET /` with only `Host` + `Connection: close` and no `User-Agent`.
Not expressible in Sigma/Suricata without TLS inspection; use as a
correlation hint in a proxy with TLS termination.

### What cannot be detected cheaply
- The DoH request contents (`/dns-query`, `application/dns-message`) - TLS.
- The C2 domain - resolved over DoH, never in plaintext DNS.
- The uploaded ZIP - TLS to the upload sink.
Host-side behavior (D1-D3) is therefore the practical detection surface.
