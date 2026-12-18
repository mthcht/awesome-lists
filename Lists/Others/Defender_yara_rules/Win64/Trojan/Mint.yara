rule Trojan_Win64_Mint_SX_2147947159_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mint.SX!MTB"
        threat_id = "2147947159"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mint"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {0f b6 44 01 07 85 c0 75 43 0f b7 44 24 20 48 8b 4c 24 30 0f b6 44 01 05 88 44 24 28 0f b7 44 24 20 48 8b 4c 24 30 0f b6 44 01 04 88 44 24 29 0f b6 44 24 28 c1 e0 08 0f b6 4c 24 29 0b c1 48 8b 8c 24 80 00 00 00 66 89 41 10 eb 12}  //weight: 3, accuracy: High
        $x_2_2 = {48 8b 44 24 20 0f b6 00 89 04 24 8b 04 24 89 44 24 04 48 8b 44 24 20 48 ff c0 48 89 44 24 20 83 7c 24 04 00 74 1c 48 8b 44 24 08 48 c1 e0 05 48 03 44 24 08 48 63 0c 24 48 03 c1 48 89 44 24 08 eb be}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mint_AHB_2147948853_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mint.AHB!MTB"
        threat_id = "2147948853"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mint"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {0f be 04 17 48 ff c2 03 c3 69 c8 01 01 00 00 8b d9 c1 eb 06 33 d9 49 3b d0 75}  //weight: 10, accuracy: High
        $x_5_2 = {48 8b ca 49 8b c1 83 e1 07 48 2b c1 0f b6 00 41 30 04 10 48 ff c2 48 3b d7 72}  //weight: 5, accuracy: High
        $x_5_3 = {48 8b c1 83 e0 07 42 0f b6 04 00 30 04 0a 48 ff c1 48 3b cf 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 1 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Mint_ABM_2147960286_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mint.ABM!MTB"
        threat_id = "2147960286"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mint"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {4e 8b 34 ca 41 0f b6 2c 1e 4f 8b 34 c8 44 8d 7b ?? 41 83 e7 ?? 43 2a 2c 3e 41 89 df 41 83 e7 ?? 43 32 2c 3e 45 8d 34 1b 42 88 2c 30 48 83 c3 01 48 39 df}  //weight: 5, accuracy: Low
        $x_5_2 = {49 0f af c8 4c 01 c9 49 89 ca 49 c1 ea ?? 44 30 14 10 48 83 c2 01 48 81 fa}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mint_AB_2147961181_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mint.AB!MTB"
        threat_id = "2147961181"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mint"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {48 63 c3 4c 8d 05 a9 be 00 00 45 8b cf 44 89 6c 24 20 41 8b d7 4c 8d 34 47 49 8b ce ff 15 51 65 00 00 41 3b c4 74 20 41 03 dd 3b de 7e d2}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mint_AB_2147961181_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mint.AB!MTB"
        threat_id = "2147961181"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mint"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {4f 8b 0c e6 47 0f b6 0c 01 4f 8b 14 e7 45 8d 58 05 41 83 e3 0f 47 2a 0c 1a 45 89 c3 41 83 e3 0f 47 32 0c 1a 46 8d 14 01 46 88 0c 17 49 83 c0 01 4c 39 c2 75 cb}  //weight: 5, accuracy: High
        $x_5_2 = {48 0f af c2 4c 01 c0 49 89 c1 49 c1 e9 38 44 30 0c 0f 48 83 c1 01 48 81 f9}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mint_KK_2147961198_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mint.KK!MTB"
        threat_id = "2147961198"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mint"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {44 89 c8 99 41 f7 fb 48 63 d2 8a 44 14 08 42 32 04 09 43 88 04 0a 49 ff c1 45 39 c8}  //weight: 20, accuracy: High
        $x_20_2 = {49 89 c1 41 83 e1 03 46 8a 4c 0c 08 44 32 0c 01 44 88 0c 02 48 ff c0 41 39 c0}  //weight: 20, accuracy: High
        $x_20_3 = {48 89 c1 83 e1 07 8a 4c 0c 08 41 32 0c 01 88 0c 02 48 ff c0 41 39 c0}  //weight: 20, accuracy: High
        $x_10_4 = {8a 88 00 01 00 00 44 8a 98 01 01 00 00 ff c1 88 88 00 01 00 00 0f b6 c9 44 8a 0c 08 45 01 cb 44 88 98 01 01 00 00 45 0f b6 db 42 8a 1c 18 88 1c 08 46 88 0c 18 44 02 0c 08 45 0f b6 c9 42 8a 0c 08 42 30 0c 12 49 ff c2 45 39 d0}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*) and 1 of ($x_10_*))) or
            ((2 of ($x_20_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Mint_SXB_2147961200_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mint.SXB!MTB"
        threat_id = "2147961200"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mint"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {0f 10 48 10 0f 11 8c 24 00 02 00 00 48 89 58 10 48 c7 40 18 0f 00 00 00 88 18 48 39 9c 24 00 02 00 00 74 53 89 5c 24 40 48 8d 94 24 f0 01 00 00 48 83 bc 24 08 02 00 00 10 48 0f 43 94 24 f0 01 00 00 48 89 5c 24 20 4c 8d 4c 24 40 44 8b 84 24 00 02 00 00 49 8b cc ff 15}  //weight: 20, accuracy: High
        $x_10_2 = {4c 8d bc 24 10 02 00 00 48 83 bc 24 28 02 00 00 10 4c 0f 43 bc 24 10 02 00 00 0f 57 c0 0f 11 84 24 f0 01 00 00 48 89 9c 24 00 02 00 00 48 89 9c 24 08 02 00 00 49 8d 76 1c bb 0f 00 00 00 48 8d bc 24 f0 01 00 00 48 3b f3 76 74}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mint_AHC_2147962123_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mint.AHC!MTB"
        threat_id = "2147962123"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mint"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {41 31 ef 41 c1 c7 ?? 43 8d 2c bf 81 c5 ?? ?? ?? ?? 45 0f b6 3c 1e 48 83 c3 ?? 45 84 ff 75}  //weight: 30, accuracy: Low
        $x_20_2 = "Data transfer complete. [" ascii //weight: 20
        $x_10_3 = "Executing scheduled tasks..." ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mint_AH_2147963686_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mint.AH!MTB"
        threat_id = "2147963686"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mint"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {66 33 4c 44 30 8b 44 24 ?? 48 98 66 89 4c 44 30 ff 44 24 ?? 8b 44 24 ?? 83 f8 0a 72}  //weight: 30, accuracy: Low
        $x_20_2 = {8b 44 24 30 8b 44 24 30 8b 4c 24 30 ff 44 24 30 83 c0 ?? 31 c2 8b 44 24 30 85 c0 74}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mint_MK_2147965026_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mint.MK!MTB"
        threat_id = "2147965026"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mint"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 89 c8 0f b6 0a 84 c9 ?? ?? 48 ff c2 0f 1f 00 88 08 48 ff c0 0f b6 0a 48 ff c2}  //weight: 20, accuracy: Low
        $x_10_2 = {48 89 c8 48 89 d1 48 89 74 24 f8 48 89 7c 24 f0 4d 89 c2 4c 89 ca 4c 8b 44 24 28 4c 8b 4c 24 30 48 83 e9 04}  //weight: 10, accuracy: High
        $x_5_3 = "REMUS LOG" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mint_MK_2147965026_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mint.MK!MTB"
        threat_id = "2147965026"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mint"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c7 44 24 14 00 00 00 00 c7 84 24 48 01 00 00 07 00 00 00 c7 84 24 44 01 00 00 00 00 00 00 66 89 84 24 34 01 00 00 8b 7d 08 8d 70 01 89 84 24 20 0d 00 00 3b fe}  //weight: 20, accuracy: High
        $x_10_2 = {83 c4 0c 83 bc 24 18 01 00 00 08 8d 84 24 04 01 00 00 0f 43 84 24 04 01 00 00 50 8d 84 24 08 0b 00 00 50}  //weight: 10, accuracy: High
        $x_5_3 = "yqsguard.log" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mint_MK_2147965026_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mint.MK!MTB"
        threat_id = "2147965026"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mint"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "Global\\Bench267Resident" wide //weight: 15
        $x_10_2 = "BENCH_UAC" wide //weight: 10
        $x_5_3 = "lure: disk pair started" ascii //weight: 5
        $x_3_4 = "bind: elevate attempt" ascii //weight: 3
        $x_2_5 = "lure: staged pair running" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mint_AHA_2147967599_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mint.AHA!MTB"
        threat_id = "2147967599"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mint"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 8b c8 83 e1 ?? 0f b6 4c 0c 68 30 0c 02 48 ff c0 48 8b 17 48 8b 4f ?? 48 2b ca 48 3b c1 72}  //weight: 30, accuracy: Low
        $x_20_2 = {0f b6 ca 32 8c 1a ?? ?? ?? ?? 80 f1 ?? 48 8d 44 24 50 4c 3b cf 48 0f 47 44 24 50 88 0c 10 48 ff c2 48 3b 54 24 60 73}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_30_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Mint_MKB_2147970479_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mint.MKB!MTB"
        threat_id = "2147970479"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mint"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {8b 44 24 78 8b 54 24 7c 8b 4d f8 48 c1 e2 20 48 0b d0 48 c1 e1 20 8b 45 f4 48 0b c8 48 2b d1 48 81 fa 00 d2 49 6b}  //weight: 15, accuracy: High
        $x_10_2 = {0f b6 84 32 00 12 00 00 0f b6 4c 24 60 32 c8 88 4c 15 90 48 ff c2 48 83 fa 09}  //weight: 10, accuracy: High
        $x_5_3 = "%sgyaoqbdjm.pid" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mint_MKC_2147970598_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mint.MKC!MTB"
        threat_id = "2147970598"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mint"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8b cb 8a 81 ?? ?? ?? ?? 34 ?? 88 44 0c 2c 41 83 f9 0d}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mint_LR_2147977424_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mint.LR!MTB"
        threat_id = "2147977424"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mint"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {41 0f b7 14 6c 89 d0 35 00 d8 ef ff 3d 00 08 ef ff 0f 42 d6 48 89 d9}  //weight: 10, accuracy: High
        $x_20_2 = {48 8d 84 24 d8 00 00 00 48 89 10 4c 89 40 08 4c 8d 84 24 40 01 00 00 49 89 00 48 8d 05 66 e6 02 00 49 89 40 08 48 8d 1d f8 12 06 00 4c 8d b4 24 90 00 00 00 4c 89 f1 48 89 da}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mint_LR_2147977424_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mint.LR!MTB"
        threat_id = "2147977424"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mint"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c7 44 24 38 40 55 53 56 c7 44 24 3c 57 41 54 41 c7 44 24 40 55 41 56 41 c7 44 24 44 57 48 81 ec c7 44 24 48 48 8d ac 24 49 8b dd 48 89 5c 24 30 41 8b fd 44 89 6c 24 24 45 8b f5 44 89 6c 24 2c}  //weight: 20, accuracy: High
        $x_10_2 = {49 8b c3 49 f7 e9 4c 8b c2 49 c1 f8 04 49 8b c0 48 c1 e8 3f 4c 03 c0 41 ff c8 49 63 c0 48 6b d8 58 49 03 da 48 8d 45 c0 48 3b c3}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Mint_MKA_2147984658_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Mint.MKA!MTB"
        threat_id = "2147984658"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Mint"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "[+] Evasion: NTDLL unhooked, ETW patched, AMSI patched" ascii //weight: 15
        $x_10_2 = "[+] Shellcode executed in-process" ascii //weight: 10
        $x_5_3 = "[+] Early Bird APC injected into %s" ascii //weight: 5
        $x_3_4 = "[+] Ghost process injected (%s)" ascii //weight: 3
        $x_2_5 = "[+] Injected into PID %s" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

