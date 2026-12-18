/*
    Trojanized libvlc.dll - Vidar-generation Rust stealer loader
    (side-loads next to genuine vlc.exe; forwards exports to renamed genuine DLL)

    Derived from full RE of the analyzed sample:
      - custom API resolver with CRC-style hash: init 0xf38e2509, poly 0xde31b805,
        single hash-hidden API = LoadLibraryA (K = 0xd1ada724)
      - PEB InLoadOrderModuleList walker via opaque fs:[0x30] arithmetic
      - AES-256-GCM config with per-byte second-layer transform
    Author: exe-bytes analysis (vibe), 2026
*/
import "pe"
import "hash"

rule Trojan_libvlc_VidarGen_RustLoader
{
    meta:
        family      = "Vidar-generation infostealer loader (Rust, 32-bit)"
        sample_note = "trojanized libvlc.dll side-loading beside genuine signed vlc.exe"
        reference   = "exe-bytes PR#2 analysis"

    strings:
        $hash_init      = { B8 09 25 8E F3 }         // mov eax, 0xf38e2509
        $hash_init_alt  = { 09 25 8E F3 }            // 0xf38e2509 (LE) anywhere
        $hash_poly      = { 05 B8 31 DE }            // 0xde31b805 (LE, code-adjacent)
        $k_loadlibrarya = { 24 A7 AD D1 }            // 0xd1ada724 = ~h("LoadLibraryA")
        $peb_ctx_magic  = { DE 76 E1 C2 }            // 0xc2e176de opaque PEB context

    condition:
        uint16(0) == 0x5A4D and pe.machine == pe.MACHINE_I386 and
        filesize > 2000000 and filesize < 5000000 and
        2 of ($hash_init, $hash_init_alt, $hash_poly) and
        $k_loadlibrarya and $peb_ctx_magic and
        pe.number_of_exports > 300 and
        pe.exports("DllMain") and pe.exports("libvlc_new")
}

rule Trojan_libvlc_pool_keystream_mixers
{
    meta:
        family      = "Vidar-generation infostealer loader - pool decode pipeline"
        sample_note = "mixer constants of the 8-byte-counter keystream that decodes the embedded stealer body; hashA/hashB bind the keystream to the genuine host DLL descriptors (anti-replacement)"
        reference   = "exe-bytes PR#2 analysis, Phase 2A/2B"
    strings:
        $mix_a = { 93 23 13 65 }       // A = 0x65132393
        $mix_b = { 6b 09 ca 6e }       // B = 0x6eca096b
        $mix_c = { 43 69 93 6f }       // C = 0x6f936943
        $mix_d = { bc 49 8f d2 }       // D = 0xd28f49bc
        $mix_e = { 5b dc 67 83 }       // E = 0x8367dc5b
        $mix_f = { 21 e1 88 2f }       // F = 0x2f88e121
        $seed_a = { 34 f1 b5 93 }      // hashA = 0x93b5f134 (host-binding seed)
        $seed_b = { 57 49 af 67 }      // hashB = 0x67af4957 (host-binding seed)
        $fixed_k1 = { 60 }             // stage-2 addend 0x60
        $fixed_k2 = { f3 }             // stage-2 multiplier 0xf3
    condition:
        uint16(0) == 0x5A4D and pe.machine == pe.MACHINE_I386 and
        5 of ($mix_a, $mix_b, $mix_c, $mix_d, $mix_e, $mix_f) and
        $seed_a and $seed_b
}

rule Stealer_body_RtkAudioService_embedded
{
    meta:
        family        = "Vidar-generation infostealer - embedded body (manual-mapped)"
        sample_note   = "stealer body PE hidden in the outer pool; planted out-of-image EP; masquerades as Realtek RtkAudioService.exe"
        sha256        = "df9a5f17615a39dedfc4d596f7ac18e5ee100c94d71d8391e1e20c9ed9204992"
        reference     = "exe-bytes PR#2 analysis, Phase 2C"
    strings:
        // harvesting schema (single-byte-XOR obfuscated string tables)
        $s1 = "logins"             ascii xor
        $s2 = "SQLite format 3"    ascii xor
        $s3 = "passwordValue"      ascii xor
        $s4 = "chrome-extension://" ascii xor
        $s5 = "fieldtype"          ascii xor
        $s6 = "APP_BOUND"          ascii xor
        // Realtek disguise (plaintext UTF-16 in .rsrc)
        $d1 = "RtkAudioService.exe" wide ascii
        $d2 = "Realtek HD Audio Manager" wide ascii
    condition:
        uint16(0) == 0x5A4D and pe.machine == pe.MACHINE_I386 and
        pe.number_of_sections == 5 and
        (
            // exact planted EP value (out-of-image decoy) at file offset 0xe8
            uint32(0xe8) == 0xce4e261d
            or
            // structural: no imports/exports + obfuscated schema strings
            (pe.number_of_imports == 0 and pe.number_of_exports == 0 and
             3 of ($s1, $s2, $s3, $s4, $s5, $s6))
            or
            // exact extracted body
            (filesize == 707072 and
             hash.sha256(0, filesize) == "df9a5f17615a39dedfc4d596f7ac18e5ee100c94d71d8391e1e20c9ed9204992")
        ) and
        1 of ($d1, $d2, $s1, $s2, $s3, $s6)
}

rule Trojan_libvlc_config_blobs
{
    meta:
        family = "Vidar-generation infostealer loader - embedded GCM config blobs"
    strings:
        $b0 = { 2B 74 EE 5B }          // getter magic for stealer fragment base
        $k1 = { 70 80 AE 9D }          // config P key start 9dae8070
        $k2 = { 82 B3 D0 1F }          // blob C458 P key start 1fd0b382
        $k3 = { 3A 52 3D C7 }          // blob B84 P key start c73d523a
        $k4 = { 74 F3 F3 18 }          // blob D380 P key start 18f3f374
    condition:
        uint16(0) == 0x5A4D and 3 of them
}
