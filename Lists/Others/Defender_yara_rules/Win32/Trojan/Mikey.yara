rule Trojan_Win32_Mikey_BK_2147750350_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.BK!MSR"
        threat_id = "2147750350"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MSR: Microsoft Security Response"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "LERKBleRM.pdb" ascii //weight: 1
        $x_1_2 = "developersEesystemsChromeibrowsersz" wide //weight: 1
        $x_2_3 = {8b 44 24 0c 88 c1 88 4c 24 27 c7 44 24 28 00 00 00 00 8a 44 24 27 8b 4c 24 28 8b 54 24 2c 81 f2 [0-4] 8b 74 24 08 88 04 0e 01 d1 89 4c 24 28 8b 54 24 14 39 d1}  //weight: 2, accuracy: Low
        $x_1_4 = {8a 9c 1c 94 00 00 00 8b 7c 24 68 89 4c 24 64 8b 4c 24 74 32 1c 0f 66 89 b4 24 c8 01 00 00 88 1c 0f}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_1_*))) or
            ((1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Mikey_SIB_2147814259_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.SIB!MTB"
        threat_id = "2147814259"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {03 ca 4f be ?? ?? ?? ?? 8a 11 41 84 d2 74 ?? [0-10] 0f be d2 8d 49 01 33 d6 69 f2 ?? ?? ?? ?? 8a 51 ff 84 d2 75 ?? 81 fe ?? ?? ?? ?? 8b 75 ?? 8b 55 ?? ff 75 ?? 8b 46 24 8d 04 78 0f b7 0c 10 8b 46 1c 8d 04 88 8b 04 10 03 c2 ff d0}  //weight: 1, accuracy: Low
        $x_1_2 = {83 f1 00 89 85 ?? ?? ?? ?? 81 f6 ?? ?? ?? ?? 89 8d ?? ?? ?? ?? 83 f2 00 c7 85 ?? ?? ?? ?? ?? ?? ?? ?? 8b ca c7 85 ?? ?? ?? ?? ?? ?? ?? ?? 8b c6 0f a4 c1 ?? c1 e0 ?? 03 f0 89 b5 ?? ?? ?? ?? 13 d1 89 95 ?? ?? ?? ?? c7 85 ?? ?? ?? ?? ?? ?? ?? ?? c7 85 ?? ?? ?? ?? ?? ?? ?? ?? 8b 95 09 8b b5 0a 8b 85 03 03 d0 8b 8d 05 13 f1 83 c2 ?? 89 95 ?? ?? ?? ?? 83 d6 ?? 89 b5 ?? ?? ?? ?? 8b 85 0b 8b 8d 0d 8b 95 00 8b b5 02 2b d0 89 95 ?? ?? ?? ?? 1b f1 89 b5 ?? ?? ?? ?? 8b b5 1b 8b 95 1c 8b 8d 14 8b 85 16 50 51 52 56 e8 ?? ?? ?? ?? 89 85 ?? ?? ?? ?? 89 95 ?? ?? ?? ?? 8b 8d 22 8b 85 23 8b 45 ?? 30 0c 07 40 89 45 26 3b 45 ?? 73}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_SPR_2147899899_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.SPR!MTB"
        threat_id = "2147899899"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "down.0814ok.info:8888/ok.txt" ascii //weight: 2
        $x_1_2 = "down.0814ok.info" ascii //weight: 1
        $x_1_3 = "down10.pdb" ascii //weight: 1
        $x_1_4 = "fuckyoumm2_filter" wide //weight: 1
        $x_1_5 = "select * from __timerevent where timerid=\"fuckyoumm2_itimer" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_GZY_2147907437_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.GZY!MTB"
        threat_id = "2147907437"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {8b 07 8b d0 c1 c2 0f 8b f0 c1 c6 0d 33 d6 c1 e8 0a 33 d0 8b c1 c1 c0 0e 8b f1 c1 ce 07 33 c6 c1 e9 03 33 c1 03 d0 03 57 c8 03 57 ec 89 57 08 01 6c 24 14 66 8b 4c 24 14 8b 44 24 18 0f bf d1}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_HNF_2147907539_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.HNF!MTB"
        threat_id = "2147907539"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {fd 73 9c b1 b9 12 f2 e2 b9 12 f2 e2 b9 12 f2 e2 db 0d e1 e2 bf 12 f2 e2 3a 0e fc e2 b8 12 f2 e2 d6 0d f8 e2 b2 12 f2 e2 d6 0d f6 e2 bb 12 f2 e2 8f 34 f9 e2 bb 12 f2 e2 b9 12 f3 e2 f3 12 f2 e2 8f 34 f6 e2 ba 12 f2 e2 51 0d f9 e2 ba 12 f2 e2 7e 14 f4 e2 b8 12 f2 e2 52 69 63 68 b9 12 f2 e2 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 50 45}  //weight: 5, accuracy: High
        $x_5_2 = {60 0d 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 30 00 00 34 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 2e 74 65 78 74 00 00 00}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_HNB_2147909116_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.HNB!MTB"
        threat_id = "2147909116"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {6d 6f 64 65 2e 0d 0d 0a 24 00 00 00 00 00 00 00 65 0d a3 87 21 6c cd d4 21 6c cd d4 21 6c cd d4 af 73 de d4 2b 6c cd d4 21 6c cd d4 20 6c cd d4 52 69 63 68 21 6c cd d4 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 50 45 00 00}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_HNC_2147909119_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.HNC!MTB"
        threat_id = "2147909119"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {03 c6 80 34 39 [0-2] 3b 05 00 [0-4] 8d 0c}  //weight: 1, accuracy: Low
        $x_1_2 = {25 73 25 73 c7 44 24 ?? 25 73 25 73 88 5c 24 04 00 c7 44 24}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win32_Mikey_ARA_2147911513_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.ARA!MTB"
        threat_id = "2147911513"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {8b 45 08 8a 16 03 c1 30 10 41 3b 4d 0c 7c f1}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_ARA_2147911513_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.ARA!MTB"
        threat_id = "2147911513"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {8b 54 24 0c 69 d2 d2 f8 62 7e 89 54 24 0c 8a 10 30 11 41 40 3b cf 75 e8}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_NG_2147926319_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.NG!MTB"
        threat_id = "2147926319"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "R1dNXJMRXwK34kzheoRu 2Y17n0mX40PUEFpdsICbUueMTVlgHVbTmelTX07T2dDSFBJVKo0SMOHKYm=" ascii //weight: 2
        $x_1_2 = "R01AXK5FUcSeKTbffn9q 2S1RG5jeoWka3EaVqIgQVSA4jLqgGZcanGq63V=" ascii //weight: 1
        $x_1_3 = "IWNY11E5dyix3krreHlacSuzTXSpgI0o8W6o11HkLMWr3DKcLh==" ascii //weight: 1
        $x_1_4 = "FisgLns4aOYn30LWLEE8HiRhTHMmLC==" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_PGM_2147939518_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.PGM!MTB"
        threat_id = "2147939518"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {51 6a 01 68 c8 71 40 00 56 ?? ?? d0 ab 40 00 6a 00 8d 95 ec ec ff ff 52 6a 01 68 bc 71 40 00 56 ?? ?? d0 ab 40 00 6a 00 8d 85 ec ec ff ff 50 6a 01 68 b8 71 40 00 56}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_AIV_2147943592_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.AIV!MTB"
        threat_id = "2147943592"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8a 0c 1f 8b 55 e8 8b 5d d4 8a 2c 1a 88 2d 55 8b 26 10 88 0d 56 8b 26 10 30 cd 88 2d 54 8b 26 10 c7 05 ?? ?? ?? ?? 4e 0a 00 00 8b 55 e4 88 2c 1a 81 c3 01 00 00 00 8b 55 f0 39 d3 89 5d c8 75 12}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_LMA_2147945892_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.LMA!MTB"
        threat_id = "2147945892"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {0f be 04 19 41 99 c7 45 fc d9 06 00 00 f7 7d fc 8b c6 c7 45 fc 05 00 00 00 80 c2 4f 30 14 37 33 d2 f7 75 fc f7 da 1b d2 23 ca 46 3b 75 0c}  //weight: 15, accuracy: High
        $x_10_2 = {8b 45 14 8b ce 8b 55 18 83 e1 07 c1 e1 03 e8 ?? ?? ?? ?? 30 04 1e 83 c6 01 83 d7 00 3b 7d 10 72 ?? ?? ?? 3b 75 0c 72 ?? 5f 5e 5b c9 c3}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_AHF_2147949653_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.AHF!MTB"
        threat_id = "2147949653"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "115"
        strings_accuracy = "High"
    strings:
        $x_50_1 = {4c 89 75 c0 48 c7 45 c8 0e 00 00 00 48 c7 45 d0 0a 00 00 00 4c 89 65 d8 48 c7 45 e0 0a 00 00 00 48 89 7d e8 48 89 5d f0}  //weight: 50, accuracy: High
        $x_30_2 = "src\\modules\\browser\\crypto\\decrypt.rs" ascii //weight: 30
        $x_30_3 = "src\\modules\\browser\\chromium\\crypto\\decrypt.rs" ascii //weight: 30
        $x_20_4 = "src\\modules\\browser\\injection\\injector.rs" ascii //weight: 20
        $x_20_5 = "src\\modules\\browser\\chromium\\injection\\injector.rs" ascii //weight: 20
        $x_10_6 = "Failed to spawn download process for " ascii //weight: 10
        $x_5_7 = "Browser executable not found at registry path" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_30_*) and 2 of ($x_20_*) and 1 of ($x_10_*) and 1 of ($x_5_*))) or
            ((1 of ($x_50_*) and 1 of ($x_30_*) and 1 of ($x_20_*) and 1 of ($x_10_*) and 1 of ($x_5_*))) or
            ((1 of ($x_50_*) and 1 of ($x_30_*) and 2 of ($x_20_*))) or
            ((1 of ($x_50_*) and 2 of ($x_30_*) and 1 of ($x_5_*))) or
            ((1 of ($x_50_*) and 2 of ($x_30_*) and 1 of ($x_10_*))) or
            ((1 of ($x_50_*) and 2 of ($x_30_*) and 1 of ($x_20_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Mikey_OPQ_2147957695_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.OPQ!MTB"
        threat_id = "2147957695"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {45 31 ff 45 89 fc 41 83 e4 03 46 8a 64 24 28 47 30 24 3b 4d 8d 67 01 4d 89 e7 4c 39 e1 75 e4}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_BAG_2147957887_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.BAG!MTB"
        threat_id = "2147957887"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {69 64 61 74 61 00 00 00 20 00 00 00 00 04 00 00 02 00 00 00 7e 01}  //weight: 10, accuracy: High
        $x_10_2 = {2e 72 73 72 63 00 00 00 00 20 00 00 00 20 04 00 00 06 00 00 00 80 01}  //weight: 10, accuracy: High
        $x_10_3 = {2e 74 68 65 6d 69 64 61 00 c0 44 00 00 40 04 00 00 00 00 00 00 86 01}  //weight: 10, accuracy: High
        $x_10_4 = {e0 2e 62 6f 6f 74 00 00 00 00 ae 22 00 00 00 49 00 00 ae 22 00 00 86 01}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_BAG_2147957887_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.BAG!MTB"
        threat_id = "2147957887"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {80 05 00 00 20 00 00 00 3c 02 00 00 20 00 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 e0}  //weight: 10, accuracy: High
        $x_10_2 = {2e 72 73 72 63 00 00 00 b8 07 00 00 00 a0 05 00 00 04 00 00 00 5c 02 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 c0}  //weight: 10, accuracy: High
        $x_10_3 = {2e 69 64 61 74 61 20 20 00 20 00 00 00 c0 05 00 00 02 00 00 00 60 02 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 c0}  //weight: 10, accuracy: High
        $x_10_4 = {a0 26 00 00 e0 05 00 00 02 00 00 00 62 02 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 e0}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_LMJ_2147959696_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.LMJ!MTB"
        threat_id = "2147959696"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8b 85 b8 fc ff ff 99 2b c2 d1 f8 33 c9 85 c0 7e ?? 66 83 b4 4d bc fe ff ff 7c 41 3b c8}  //weight: 20, accuracy: Low
        $x_10_2 = {8b 46 0c 31 03 8b 06 83 e8 15 41 c1 e8 02 83 c3 04 3b c8}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_POME_2147959751_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.POME!MTB"
        threat_id = "2147959751"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8d 51 ff 83 e2 ?? 0f b6 92 ?? ?? ?? ?? 89 ce 83 e6 ?? 8a b6 ?? ?? ?? ?? 32 54 0f ff 32 34 0f 88 54 08 ff 88 34 08 83 c1 ?? 81 f9 ?? ?? ?? ?? 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_LMK_2147960055_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.LMK!MTB"
        threat_id = "2147960055"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {52 c6 44 24 1c 43 88 44 24 1e 88 4c 24 1f c6 44 24 20 74 88 44 24 21 c6 44 24 22 54 c6 44 24 23 68 88 44 24 25 88 4c 24 26 c6 44 24 27 64 c6 44 24 28 00}  //weight: 20, accuracy: High
        $x_10_2 = {8b b4 24 88 06 00 00 8b c6 57 8d 50 02 66 8b 08 83 c0 02 66 85 c9 75 ?? 2b c2 d1 f8 8d 0c 46 89 4c 24 54 8b c1 3b ce}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_ABM_2147960607_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.ABM!MTB"
        threat_id = "2147960607"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8a c3 02 45 08 30 87 ?? ?? ?? ?? 83 7d 08 03 ?? ?? 89 75 08 eb ?? ff 45 08 47 81 ff}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_AD_2147960942_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.AD!MTB"
        threat_id = "2147960942"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {8a 01 3c 31 74 1b 3c 33 74 17 83 ff 04 72 50 8a 01 3c 62 75 4a 80 79 01 63 75 44 80 79 02 31 75 3e 33 d2 3c 62 0f 94 c2 8d 14 d5 22 00 00 00 3b fa 73 02 8b d7 33 f6 85 d2 74 18 0f b6 04 0e 6a 00 50 e8 4b ff ff ff 83 c4 08 85 c0 74 11 46 3b f2 72 e8}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_LMN_2147963470_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.LMN!MTB"
        threat_id = "2147963470"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "45"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "REST IN PISS, FOREVER MISS!" ascii //weight: 1
        $x_2_2 = "WARNING: Getting rid of Bonzi will also" ascii //weight: 2
        $x_3_3 = "Prepare to meet your biggest enemy again" ascii //weight: 3
        $x_4_4 = "Ok I'll" ascii //weight: 4
        $x_5_5 = "LET'S FIGHT!" ascii //weight: 5
        $x_6_6 = "rekt.exe" ascii //weight: 6
        $x_7_7 = "END MY PAIN!" ascii //weight: 7
        $x_8_8 = "VineMEMZ" ascii //weight: 8
        $x_9_9 = "BonziBDY_35.EXE" ascii //weight: 9
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_PGMY_2147964393_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.PGMY!MTB"
        threat_id = "2147964393"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {ff 15 0c 30 40 00 [0-8] ff 4c 24 ?? ?? ?? ?? 33 c0 [0-26] 75 02 ?? ?? ?? ?? 00 40 40 00 32 88 b8 15 40 00 [0-8] 80 f1 ?? 88 88 [0-15] 01 3d 20 14 00 00 72 d1}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_PGMY_2147964393_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.PGMY!MTB"
        threat_id = "2147964393"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "http://178.16.54.109/xmrig.exe" ascii //weight: 5
        $x_5_2 = "/c %s -o 178.16.54.109:6060 -u 83h9mBvy1LL2qW6c2HeWczYVJQsFDF7RfVqDnaiSfFBdDcxfyJfWhRnZqZkY5chb5b6tmKZ1PPhuQbNgXggCdwTrMYWN8hi" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_KK_2147965600_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.KK!MTB"
        threat_id = "2147965600"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {50 6a 00 6a 00 6a 00 6a 00 6a 00 8d 44 24 2c 50 ff 15}  //weight: 20, accuracy: High
        $x_10_2 = "\\doenerium-main\\electron\\node_modules\\boukiapi\\build\\Release\\qzescmomzywn.pdb" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_LRD_2147965689_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.LRD!MTB"
        threat_id = "2147965689"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "41"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {32 10 40 88 16 83 ef 01 75 ?? 8b 4c 24 20 4b 2b c5 46}  //weight: 20, accuracy: Low
        $x_1_2 = "CreateRemoteThread" ascii //weight: 1
        $x_2_3 = "http://%s%s" ascii //weight: 2
        $x_3_4 = "SeDebugPrivilege" ascii //weight: 3
        $x_4_5 = "download-" ascii //weight: 4
        $x_5_6 = "update-" ascii //weight: 5
        $x_6_7 = "checkin:" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_LRD_2147965689_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.LRD!MTB"
        threat_id = "2147965689"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "] Payload should resolve remaining imports, or the application will crash" ascii //weight: 1
        $x_2_2 = "Invalid payload: %p" ascii //weight: 2
        $x_3_3 = "Resuming added thread..." ascii //weight: 3
        $x_4_4 = "[OK] Injected into a new process" ascii //weight: 4
        $x_5_5 = "[ERR] env %s, required by ChimeraPE loader, is not set." ascii //weight: 5
        $x_5_6 = "You just deployed a ChimeraPE" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((2 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_1_*))) or
            ((2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Mikey_AHB_2147965715_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.AHB!MTB"
        threat_id = "2147965715"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "PlumEnCryptFileExtractFromMemoryExA" ascii //weight: 40
        $x_30_2 = "PlumUnPackOneFileStoreInMemoryA" ascii //weight: 30
        $x_20_3 = "PlumCatEnCryptMACByPath" ascii //weight: 20
        $x_10_4 = "EnCipher@CPlumCipherA" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_PGME_2147966529_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.PGME!MTB"
        threat_id = "2147966529"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8a 81 00 80 42 00 c0 c8 03 32 83 ?? ?? ?? ?? 88 81 00 80 42 00 8d 43 01 99 41 f7 fe 8b da 81 f9 ?? ?? ?? ?? 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_ABVT_2147966971_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.ABVT!MTB"
        threat_id = "2147966971"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {34 33 2e 31 36 30 2e 32 31 31 2e 32 31 2f 63 68 66 73 2f 73 68 61 72 65 64 2f [0-15] 2e 62 69 6e}  //weight: 3, accuracy: Low
        $x_2_2 = "schtasks /create" ascii //weight: 2
        $x_1_3 = "sc onlogon /rl highest /f" ascii //weight: 1
        $x_1_4 = "CreatePersistentTask called" ascii //weight: 1
        $x_1_5 = "Executing shellcode" ascii //weight: 1
        $x_1_6 = "Delaying execution" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_ABMK_2147966992_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.ABMK!MTB"
        threat_id = "2147966992"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {83 f8 11 74 ?? 8a 0c 07 89 c2 83 e2 07 ?? c1 [0-1] 32 8c 16 ?? ?? ?? ?? 88 0c 07 40 eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_LRE_2147967298_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.LRE!MTB"
        threat_id = "2147967298"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "45"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Failed to copy file to temporary folder." ascii //weight: 1
        $x_2_2 = "tempApp.exe" ascii //weight: 2
        $x_3_3 = "Failed to delete shellcode file." ascii //weight: 3
        $x_4_4 = "Failed to allocate memory for shellcode." ascii //weight: 4
        $x_5_5 = "Failed to read shellcode from file." ascii //weight: 5
        $x_6_6 = "Failed to open shellcode file." ascii //weight: 6
        $x_7_7 = "Failed to download shellcode." ascii //weight: 7
        $x_8_8 = "shellcode.bin" ascii //weight: 8
        $x_9_9 = "Hello from MFC!" ascii //weight: 9
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_AMK_2147967492_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.AMK!MTB"
        threat_id = "2147967492"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8b c8 83 e1 03 8a 4c 0d f4 30 88 ?? ?? ?? ?? 40 3d 05 5c 00 00 72}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_LRJ_2147968792_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.LRJ!MTB"
        threat_id = "2147968792"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8a 86 94 50 01 10 8a 97 88 50 01 10 32 d0 80 e2 27 32 d0 8a 04 29 32 c2 33 d2 88 04 29 8d 46 01 be 0c 00 00 00 f7 f6 8d 47 01 bf 0c 00 00 00 8b f2 33 d2 f7 f7 41 3b cb}  //weight: 20, accuracy: High
        $x_10_2 = {8b 8c 24 18 02 00 00 33 c0 55 56 8a 01 57 48 89 5c 24 10 74 ?? 83 e8 02}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_ABMX_2147970362_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.ABMX!MTB"
        threat_id = "2147970362"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "Connecting to host" ascii //weight: 1
        $x_1_2 = {68 74 74 70 3a 2f 2f 31 30 33 2e 37 33 2e 31 36 31 2e 32 33 38 2f 63 68 66 73 2f 73 68 61 72 65 64 2f [0-15] 2e 62 69 6e}  //weight: 1, accuracy: Low
        $x_1_3 = "CreatePersistentTask called (using registry)" ascii //weight: 1
        $x_1_4 = "Shellcode Loader Started" ascii //weight: 1
        $x_1_5 = "Copying shellcode to executable memory" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_LRL_2147972501_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.LRL!MTB"
        threat_id = "2147972501"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "%s\\Excel.exe" ascii //weight: 1
        $x_2_2 = "[*] Dang khoi dong NG QLTool..." ascii //weight: 2
        $x_3_3 = "Dang tai NG QLTool..." ascii //weight: 3
        $x_4_4 = "cmd /c rmdir /s /q \"%s\"" ascii //weight: 4
        $x_5_5 = "powershell -NoProfile -ExecutionPolicy Bypass -Command \"Expand-Archive -Force -LiteralPath '%s' -DestinationPath '%s'\"" ascii //weight: 5
        $x_6_6 = "[+] Da tao shortcut tren Desktop." ascii //weight: 6
        $x_7_7 = "] Thu lai lan %d..." ascii //weight: 7
        $x_8_8 = "] Khong tim thay zip: %s" ascii //weight: 8
        $x_9_9 = "] Khong the chay PowerShell" ascii //weight: 9
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_1_*))) or
            ((1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*))) or
            ((1 of ($x_9_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_1_*))) or
            ((1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*))) or
            ((1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*))) or
            ((1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_1_*))) or
            ((1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_2_*))) or
            ((1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*))) or
            ((1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*))) or
            ((1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_1_*))) or
            ((1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_2_*))) or
            ((1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_3_*))) or
            ((1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*))) or
            ((1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Mikey_LRC_2147974595_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.LRC!MTB"
        threat_id = "2147974595"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "36"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {81 ec 88 00 00 00 c7 45 8c 00 00 00 00 8b 45 08 89 45 f0 c7 45 f4 00 00 00 00 c6 45 d8 52 c6 45 d9 65 c6 45 da 61 c6 45 db 64 c6 45 dc 46 c6 45 dd 69 c6 45 de 6c c6 45 df 65 c6 45 e0 00 8d 4d d8 51}  //weight: 10, accuracy: High
        $x_20_2 = {83 c4 0c c6 45 b8 33 b8 01 00 00 00 6b c8 00 8a 94 0d b9 fe ff ff 88 55 e8}  //weight: 20, accuracy: High
        $x_1_3 = "%s\\log\\%s_RuntimeLog_%d_%02d_%02d_%02d%02d%02d.log" ascii //weight: 1
        $x_2_4 = "Log Format:<Current Time>[Thread ID]<File,Line>:..." ascii //weight: 2
        $x_3_5 = "\\log\\%s_RuntimeLog_%d_%02d_%02d.log" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_LR_2147978897_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.LR!MTB"
        threat_id = "2147978897"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {6b ce 1c 84 db 75 ?? 38 5c 0c 51 74 ?? b3 01 ff 74 0c 48 80 7c 0c 54 00 ba 24 fe 04 10 ff 74 0c 48 b8 68 37 05 10 0f 44 c2}  //weight: 20, accuracy: Low
        $x_10_2 = {8b 44 24 14 8a 5e 05 0f b6 d3 8b 40 10 0f b6 48 14 f7 d1 23 d1 f6 c2 03 74 ?? 80 f3 03 88 5e 05}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_LR_2147978897_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.LR!MTB"
        threat_id = "2147978897"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "66"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "schtasks /Create /sc MINUTE /mo 1 /tn tmkeeprunning /tr" ascii //weight: 1
        $x_2_2 = "{\\'mark\\':\\'ret\\',\\'id\\':" ascii //weight: 2
        $x_3_3 = "{\\'c\\':\\'fun\\',\\'a\\':\\'tick\\'" ascii //weight: 3
        $x_4_4 = "/api100.php" ascii //weight: 4
        $x_5_5 = "yd\\tmlr.del" ascii //weight: 5
        $x_6_6 = "yd\\gzimg.jpg" ascii //weight: 6
        $x_7_7 = "{\"name\":\"baiguoshu\",\"type\":\"showlogo\"}" ascii //weight: 7
        $x_8_8 = "inject-helper64.exe msvcrts.dll 0" ascii //weight: 8
        $x_9_9 = "Y@%s->[P:%05x][T:%05x][%s]->[%s] %s" ascii //weight: 9
        $x_10_10 = "schtasks /delete /tn tmkeeprunning /f" ascii //weight: 10
        $x_11_11 = "cmd /c powercfg /devicedisablewake \"" ascii //weight: 11
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_PM_2147979433_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.PM!MTB"
        threat_id = "2147979433"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {75 02 33 f6 [0-4] 8a 8e 00 40 40 00 32 ?? ?? 15 40 00 [0-4] 80 f1 ?? 88 ?? ?? 15 40 00 [0-8] 83 c6 01 [0-2] 20 14 00 00 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Mikey_SE_2147982273_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Mikey.SE!MTB"
        threat_id = "2147982273"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Mikey"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "PAYLOAD:" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

