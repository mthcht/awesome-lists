rule Trojan_Win64_DllHijack_DA_2147845629_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.DA!MTB"
        threat_id = "2147845629"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 01 48 8d 49 01 04 4b ff c2 34 3f 2c 4b 88 41 ff 3b 54 24 48}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_DA_2147845629_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.DA!MTB"
        threat_id = "2147845629"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {49 8b 45 08 48 8d 50 f0 48 39 ca 76 ?? 48 89 c8 31 d2 4c 8b 4c 24 40 48 f7 74 24 48 49 8b 45 00 41 8a 14 11 32 54 08 10 89 c8 41 0f af c0 31 c2 88 14 0b 48 ff c1 eb}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_AG_2147913606_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.AG!MTB"
        threat_id = "2147913606"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {48 83 f9 60 0f 84 aa 00 00 00 48 8d 34 08 48 ff c1 45 31 c0 49 83 f8 06 74 1a 46 8a 8c 04 70 01 00 00 46 32 0c 02 49 ff c0 41 80 f9 c9 74 e5 48 ff c2 eb cc}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_AG_2147913606_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.AG!MTB"
        threat_id = "2147913606"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {0f b6 08 0f b6 45 f7 48 8b 55 10 48 98 0f b6 54 02 02 4c 8b 45 ?? 48 8b 45 f8 4c 01 c0 31 ca 88 10 48 83 45 f8 01 48 8b 45 f8 48 3b 45 ?? 0f}  //weight: 4, accuracy: Low
        $x_1_2 = {b9 e8 03 00 00 48 8b 05 b1 50 01 00 ff d0 8b 05 ?? ?? ?? 00 85 c0 74}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_GZT_2147922425_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.GZT!MTB"
        threat_id = "2147922425"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {4f b7 44 86 df 14 a2 5a 6a aa 00 2f 5b 33 f4 20 d1}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_GZT_2147922425_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.GZT!MTB"
        threat_id = "2147922425"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {5b 5d 9c 31 66 ab b6 2a 8b 64 ac 4a}  //weight: 5, accuracy: High
        $x_5_2 = {b0 02 6b 28 d4 2a 0e 31 d0}  //weight: 5, accuracy: High
        $x_1_3 = "eqf.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_ADH_2147924704_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.ADH!MTB"
        threat_id = "2147924704"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {d3 2a 45 3c 13 ab 65 ad 1b e3 0d a4 c3 ab ed 34 0b 43 35 2d 33 3a ad}  //weight: 5, accuracy: High
        $x_3_2 = {66 44 1b d7 4c 33 c7 45 8d 80 ?? ?? ?? ?? 45 0f b6 da 4a 8d 3c d5 ?? ?? ?? ?? 49 d1 f0 66 41 81 ea 87 39 66 41 c1 fa 24 41 0f 97 c2}  //weight: 3, accuracy: Low
        $x_2_3 = {51 41 53 f6 d3 8b 9c 1c ?? ?? ?? ?? 41 81 e0 11 b0 1b 67 81 f3 9a 5f 94 82 48 c1 cf a8 d1 c3 42 8d 9c 03 ?? ?? ?? ?? 41 87 fa 44 32 c7 41 50 f7 d3}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_MKV_2147924865_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.MKV!MTB"
        threat_id = "2147924865"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {01 d0 99 f7 f9 48 63 d2 0f b6 84 14 ?? ?? ?? ?? 42 32 04 07 42 88 44 05 00 49 83 c0 01 4c 39 c6 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_MKV_2147924865_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.MKV!MTB"
        threat_id = "2147924865"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {45 8b c0 4f 8d 44 c7 10 44 8b c8 46 0f b6 4c 0f ?? 44 8b d1 41 c1 fa 1f 41 83 e2 07 44 03 d1 41 83 e2 f8 41 2b ca c1 e1 03 49 d3 e1 4d 31 08 ff c0 3b d0 7f}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_AMC_2147930142_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.AMC!MTB"
        threat_id = "2147930142"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 8b 44 24 20 4c 8d 4c 24 20 ba 01 00 00 00 48 8b cf ff d0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_ASJ_2147932688_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.ASJ!MTB"
        threat_id = "2147932688"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 f7 f1 48 8b c2 0f b6 44 04 ?? 8b 4c 24 ?? 33 c8 8b c1 48 63 4c 24 ?? 48 8b 54 24 ?? 88 04 0a eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_CCJU_2147935877_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.CCJU!MTB"
        threat_id = "2147935877"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "CreateBackdoor" ascii //weight: 2
        $x_2_2 = "QueryDeviceInformation" ascii //weight: 2
        $x_1_3 = "bindShell" ascii //weight: 1
        $x_1_4 = "rundll32 windowscoredeviceinfo.dll,CreateBackdoor" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_BS_2147935906_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.BS!MTB"
        threat_id = "2147935906"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {31 c3 0f b6 45 f8 ba 0e 00 00 00 89 c1 e8 ?? ?? ff ff 31 d8 48 8b 4d 20 8b 55 fc 48 63 d2 88 44 91 03 83 45 fc 01 83 7d fc 03 0f 8e}  //weight: 2, accuracy: Low
        $x_2_2 = {0f b6 45 ff 48 8b 55 10 48 01 d0 44 0f b6 00 0f b6 45 ff 48 8b 55 18 48 01 d0 0f b6 08 0f b6 45 ff 48 8b 55 10 48 01 c2 44 89 c0 31 c8 88 02 80 45 ff 01 80 7d ff 0f 76}  //weight: 2, accuracy: High
        $x_1_3 = "PrintUIEntryW" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_ADL_2147939353_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.ADL!MTB"
        threat_id = "2147939353"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8b 05 24 ca 00 00 65 48 8b 0c 25 58 00 00 00 48 8b 04 c1 48 8d b0 8c 00 00 00 48 89 f1 c5 f8 77 e8 ?? ?? ?? ?? 48 89 f1 ff 15 ?? ?? ?? ?? 48 89 c6 4d 85 f6 0f 95 c0 48 85 ed 0f 95 c1 20 c1 48 85 f6 0f 95 c0 84 c1}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_ADL_2147939353_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.ADL!MTB"
        threat_id = "2147939353"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 89 44 24 48 48 8d 84 24 80 00 00 00 48 89 44 24 40 48 89 74 24 38 48 89 74 24 30 c7 44 24 28 04 00 00 00 89 74 24 20 45 33 c9 45 33 c0 49 8b d6 33 c9}  //weight: 2, accuracy: High
        $x_3_2 = {8d 56 01 b9 ff ff 1f 00 ff 15 ?? ?? ?? ?? 48 8b f8 48 89 44 24 50 45 8b f4 c7 44 24 20 40 00 00 00 41 b9 00 30 00 00 45 8b c4 33 d2 48 8b c8}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_BY_2147939768_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.BY!MTB"
        threat_id = "2147939768"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {42 0f b6 0c 08 03 d1 81 e2 ff 00 00 80 7d 0a ff ca 81 ca 00 ff ff ff ff c2 48 63 c2 49 ff c2 42 0f b6 0c 08 41 30 4a ff 49 ff c8 0f 85}  //weight: 4, accuracy: High
        $x_1_2 = {0f b6 d1 43 0f b6 0c 0b 42 0f b6 04 0a 43 88 04 0b 42 88 0c 0a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_C_2147946500_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.C!MTB"
        threat_id = "2147946500"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {41 8b 08 44 8b 0d ?? ?? ?? ?? 48 03 cf eb ?? 41 0f b7 4c 55 00 48 8b 85 ?? ?? ?? ?? 8b 04 88 48 03 c7 eb ?? 0f b6 c0 48 ff c1 46 8d 0c 48}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_C_2147946500_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.C!MTB"
        threat_id = "2147946500"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "----SiegeBoundaryx7Ma4YWxkTrZu0gW" ascii //weight: 40
        $x_30_2 = "username\":\"exfil\"}" ascii //weight: 30
        $x_20_3 = "(NSS_Init failed - primary password" ascii //weight: 20
        $x_10_4 = "(nss3.dll load failed)" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_KK_2147951029_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.KK!MTB"
        threat_id = "2147951029"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8a c1 41 2a c5 32 44 0d b7 88 44 0d d7 48 ff c1 48 83 f9 0f 72}  //weight: 20, accuracy: High
        $x_10_2 = {8d 41 bd 32 44 0d d0 88 44 0d f0 48 ff c1 48 83 f9 0d 72}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_KK_2147951029_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.KK!MTB"
        threat_id = "2147951029"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {44 8d 40 fc 42 81 34 01 91 3f c4 6b 41 89 c0 83 c0 04 39 c2}  //weight: 20, accuracy: High
        $x_10_2 = {49 89 c0 41 83 e0 03 47 0f b6 04 01 44 30 04 01 48 83 c0 01 39 d0}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_KK_2147951029_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.KK!MTB"
        threat_id = "2147951029"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 8d 50 01 49 83 c3 01 44 0f b6 c2 0f b6 d2 0f b6 04 14 42 8d 0c 08 44 0f b6 c9 0f b6 c9 44 0f b6 14 0c 44 88 14 14 88 04 0c 02 04 14 0f b6 c0 0f b6 04 04 41 30 43 ff 49 39 db}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_KK_2147951029_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.KK!MTB"
        threat_id = "2147951029"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8b d1 4c 8d 44 17 10 0f b6 54 10 10 41 30 10 ff c1 44 3b f1 7f ea}  //weight: 20, accuracy: High
        $x_10_2 = {8b c6 48 0f af c8 48 c1 e9 ?? 6b c9 ?? 44 8b f6 44 2b f1 41 83 fe}  //weight: 10, accuracy: Low
        $x_10_3 = {8b c7 48 0f af c8 48 c1 e9 ?? 6b c9 ?? 44 8b f7 44 2b f1 41 83 fe}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*) and 1 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_DllHijack_KK_2147951029_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.KK!MTB"
        threat_id = "2147951029"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {45 8b ca 46 0f b6 04 49 41 8d 50 9f 80 fa 19 41 8d 40 e0 0f b6 c8 41 0f 47 c8 41 ff c2 42 88 8c ?? ?? ?? 00 00 49 8b 4b 50 66}  //weight: 20, accuracy: Low
        $x_10_2 = {8d 42 01 0f b6 d0 4d 8d 5b 01 0f b6 0c 14 8d 04 0b 0f b6 d8 0f b6 04 1c 88 04 14 88 0c 1c 0f b6 04 14 48 03 c8 0f b6 c1 0f b6 0c 04 41 30 4b ff 49 83 e8 01}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_KK_2147951029_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.KK!MTB"
        threat_id = "2147951029"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {c6 44 24 30 90 c6 44 24 31 90 c6 44 24 32 90 c6 44 24 33 90 48 8d 44 24 48 48 89 44 24 20 41 b9 04 00 00 00 4c 8d 44 24 30 48 8b 54 24 38 48 8b 4c 24 40}  //weight: 20, accuracy: High
        $x_10_2 = {48 8b 44 24 30 48 63 40 3c 48 8b 0d ?? ?? ?? ?? 48 03 c8 48 8b c1 48 89 44 24 40 b8 08 00 00 00 48 6b c0 00 48 8b 4c 24 40 48 8b 84 01 88 00 00 00 48 89 44 24 38 83 7c 24 3c 00}  //weight: 10, accuracy: Low
        $x_5_3 = "lpinfos.dll" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_GVB_2147951939_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.GVB!MTB"
        threat_id = "2147951939"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {49 89 c2 83 c2 01 0f b6 ca 0f b6 44 0c 20 48 89 ca 44 8d 04 38 45 0f b6 c0 46 0f b6 4c 04 20 4c 89 c7 44 88 4c 0c 20 42 88 44 04 20 02 44 0c 20 0f b6 c0 0f b6 44 04 20 42 32 04 16 4d 39 da 42 88 04 13 49 8d 42 01 75 b7}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_GXT_2147954927_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.GXT!MTB"
        threat_id = "2147954927"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {31 d0 89 85 ?? ?? ?? ?? 0f b6 95 ?? ?? ?? ?? 0f b6 85 ?? ?? ?? ?? 89 c1 d3 e2 89 d0 66 89 85 ?? ?? ?? ?? 83 85 ?? ?? ?? ?? 01 0f b6 85 ?? ?? ?? ?? 39 85}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_AHB_2147955080_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.AHB!MTB"
        threat_id = "2147955080"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 8b 06 48 8b 4e ?? 42 0f b7 04 68 8b 04 81 49 01 c6 4c 89 f7 48 89 f8}  //weight: 20, accuracy: Low
        $x_30_2 = {ff c2 80 3c 11 00 75 ?? 85 d2 74 ?? 48 63 d2 45 31 c0 46 0f b6 0c 01 41 8d 04 41 49 ff c0 4c 39 c2 75}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_GVC_2147956826_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.GVC!MTB"
        threat_id = "2147956826"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 00 8b c0 48 8b 4d f8 48 c1 e1 05 48 8b 55 f8 48 c1 ea 02 48 33 ca 48 33 c1 48 89 45 f8 8b 45 f4 ff c0 89 45 f4 8b 45 f4 3b 45 28 0f 9c c0 0f b6 c0 89 45 f0 83 7d f0 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_HR_2147957784_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.HR!MTB"
        threat_id = "2147957784"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4c 8b e0 65 48 8b 04 25 60 00 00 00 4c 8b 78 18 49 83 c7 20 4d 8b 37 4d 3b f7}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_GDX_2147958563_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.GDX!MTB"
        threat_id = "2147958563"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {31 d2 48 8d 05 ?? ?? ?? ?? 31 c9 49 39 d7 ?? ?? 44 8a 04 01 45 32 04 16 41 c0 c0 04 45 88 04 16 48 ff c2 ff c1 83 e1 0f}  //weight: 5, accuracy: Low
        $x_5_2 = {6a 40 41 59 31 c9 4c 89 fa 41 b8 00 30 00 00 ff 15}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_AB_2147959073_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.AB!MTB"
        threat_id = "2147959073"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 44 24 20 48 8b 4c 24 60 0f be 04 01 89 44 24 28 33 d2 8b 44 24 20 b9 08 00 00 00 f7 f1 8b c2 8b c0 8b 4c 24 28 33 4c 84 30 8b c1 8b 4c 24 20 48 8b 54 24 68 88 04 0a eb b2}  //weight: 1, accuracy: High
        $x_1_2 = "genericloader.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_FG_2147959575_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.FG!MTB"
        threat_id = "2147959575"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8b 55 f8 48 8b 45 d0 48 01 d0 0f b6 10 48 8b 4d f8 48 8b 45 d0 48 01 c8 83 f2 ?? 88 10 48 83 45 d0 01}  //weight: 1, accuracy: Low
        $x_1_2 = {48 8b 55 d8 48 8b 45 e8 48 01 d0 0f b6 10 48 8b 4d d8 48 8b 45 e8 48 01 c8 83 f2 ?? 88 10 48 83 45 e8 01 48 8b 45 e8 48 3b 45 d0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_DllHijack_GVE_2147960591_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.GVE!MTB"
        threat_id = "2147960591"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {2b c1 0f 57 c0 f2 48 0f 2a c0 f2 0f 59 44 24 28 f2 0f 2c c0 89 45 83 48 63 44 24 20 44 8b 44 86 04 44 23 45 83 45 03 c0 48 63 44 24 20 8b 54 86 04 41 2b d0 03 54 24 48 48 63 44 24 20 89 54 86 04}  //weight: 1, accuracy: High
        $x_1_2 = {f3 0f e6 c9 66 0f 6e c0 48 8b 43 08 48 39 03 f3 0f e6 c0 0f 94 c1 33 d2 f2 0f 58 c0 f2 0f 5c c8 0f 57 c0 f2 48 0f 2a c1 f2 0f 59 c8 f2 0f 11 4c 24 40}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_DllHijack_GTV_2147960624_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.GTV!MTB"
        threat_id = "2147960624"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {33 00 32 00 30 00 32 00 35 00 00 00 00 00 00 00 72 64 66 59 2a 26 36 38 93 05 b8 32 a3 09 d7}  //weight: 10, accuracy: High
        $x_1_2 = "47c32025" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_LMA_2147961320_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.LMA!MTB"
        threat_id = "2147961320"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {33 d2 49 8b c0 49 f7 f2 0f b6 04 0a 43 30 04 01 49 ff c0 48 8b 4c 24 48 48 8b c1 4c 8b 4c 24 40 49 2b c1 4c 3b c0}  //weight: 20, accuracy: High
        $x_10_2 = "Erro ao carregar o arquivo DLL para mem" ascii //weight: 10
        $x_3_3 = "dulo em mem" ascii //weight: 3
        $x_2_4 = "Erro ao carregar a DLL na mem" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_WD_2147964749_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.WD!MTB"
        threat_id = "2147964749"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {49 83 fe 10 73 1b 4a 8d 0c 37 e8 ?? ?? ?? ?? 49 33 04 1e 4a 89 84 35 40 04 00 00 49 83 c6 08 eb df}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_LR_2147964863_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.LR!MTB"
        threat_id = "2147964863"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {41 0f b6 04 08 48 33 f8 48 0f af fe 48 ff c1 49 3b cb 72 ?? 48 8b 74 24 20}  //weight: 20, accuracy: Low
        $x_10_2 = {44 89 45 97 89 55 9b 8b 4d 7f 8b d1 0f ba f2 0f 0f ba e1 0f 0f 43 d1 8b ca 0f ba f1 0e 0f ba e2 0e 0f 43 ca 44 8b d9 41 0f ba f3 12 0f ba e1 12}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_LR_2147964863_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.LR!MTB"
        threat_id = "2147964863"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {45 08 c8 80 ca 1b 41 80 f0 ff 41 20 d0 48 63 d0 44 88 04 11 2d 92 06 17 42 83 c0 01 05 92 06 17 42 83 f8 12 89 44 24 04}  //weight: 20, accuracy: High
        $x_10_2 = {8b 44 24 04 48 8b 4c 24 10 4c 8b 44 24 08 48 8b 54 24 18 4c 63 c8 42 8a 14 0a 41 89 c1 41 83 e1 0f 4d 63 c9 47 8a 0c 08 41 88 d2 41 80 f2 ff}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_LR_2147964863_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.LR!MTB"
        threat_id = "2147964863"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 89 5c 24 10 57 48 83 ec 20 c7 44 24 40 ?? ?? ?? ?? 8b fa c7 44 24 30 ?? ?? ?? ?? 44 8b 44 24 30 8b 44 24 40 49 33 c0 4c 8b 04 08 4d 85 c0}  //weight: 20, accuracy: Low
        $x_10_2 = {8d 4a ff 89 8b 28 08 00 00 4c 8b 44 d3 20 85 c9 0f 8e ?? ?? ?? ?? ff c9 48 8d 14 d3 89 8b 28 08 00 00 81 f9 00 01 00 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_LR_2147964863_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.LR!MTB"
        threat_id = "2147964863"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 8d 4c 24 20 4c 3b ca 66 89 7c 24 20 f3 0f 7f 44 24 30 49 0f 42 d1 48 83 7c 24 58 08 4c 8d 4c 24 40 4c 0f 43 4c 24 40 48 83 fa 07 77 ?? 48 8d 1c 12 48 89 54 24 30 4c 8b c3 49 8b d1}  //weight: 10, accuracy: Low
        $x_1_2 = "%%SystemRoot%%\\System32\\svchost.exe -k \"%s\"" ascii //weight: 1
        $x_2_3 = "C:\\Users\\Public\\Music\\Service.dll" ascii //weight: 2
        $x_3_4 = "C:\\Users\\Public\\Music\\atl.ini" ascii //weight: 3
        $x_4_5 = "ServiceDll" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_LR_2147964863_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.LR!MTB"
        threat_id = "2147964863"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "# apc_inject_ps.ps1" ascii //weight: 1
        $x_2_2 = "$taskCommand = \"C:\\path\\to\\BlizzardBrowser.exe\"" ascii //weight: 2
        $x_3_3 = "Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue" ascii //weight: 3
        $x_4_4 = "# ========== Scheduled task (kept as-is) ==========" ascii //weight: 4
        $x_5_5 = "$taskName    = \"BlizzardBrowser\"" ascii //weight: 5
        $x_6_6 = "    Write-Host \"[+] Task '$taskName' created successfully\"" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_LR_2147964863_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.LR!MTB"
        threat_id = "2147964863"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Degisikliklerin etkinlesmesi icin bilgisayarinizi yeniden baslatin." ascii //weight: 1
        $x_2_2 = "=== ORJINAL VANGUARD'A GERI DONMEK ICIN ===" ascii //weight: 2
        $x_3_3 = "1. Yonetici olarak CMD acin ve su komutlari girin:" ascii //weight: 3
        $x_4_4 = "2. Riot Client'i acin, Valorant'a tiklayin." ascii //weight: 4
        $x_5_5 = "3. 'Onar' veya 'Guncelle' secenegine tiklayarak Vanguard'i tekrar indirin." ascii //weight: 5
        $x_6_6 = "4. Bilgisayarinizi yeniden baslatin." ascii //weight: 6
        $x_7_7 = "taskkill /F /IM vgc.exe >nul 2>" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_LR_2147964863_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.LR!MTB"
        threat_id = "2147964863"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "55"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[*] Running Anti-Debug checks..." ascii //weight: 1
        $x_2_2 = "  [!!] DEBUGGER DETECTED!" ascii //weight: 2
        $x_3_3 = "  [!!] SANDBOX DETECTED!" ascii //weight: 3
        $x_4_4 = "[*] All checks completed." ascii //weight: 4
        $x_5_5 = "  Debug Score:   %d / 31  (Threshold: 5)" ascii //weight: 5
        $x_6_6 = "  Sandbox Score: %d / 19  (Threshold: 5)" ascii //weight: 6
        $x_7_7 = "  [ACTION] Environment is clean. Proceeding." ascii //weight: 7
        $x_8_8 = "  [ACTION] Hostile environment detected. Aborting." ascii //weight: 8
        $x_9_9 = "DisableInformationProtectionControl" ascii //weight: 9
        $x_10_10 = "DisableIntrusionPreventionSystem" ascii //weight: 10
        $x_11_11 = "DisableRealtimeMonitoring" ascii //weight: 11
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_11_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_1_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_1_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_3_*) and 1 of ($x_1_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_4_*))) or
            ((1 of ($x_11_*) and 1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_DllHijack_LRA_2147965374_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.LRA!MTB"
        threat_id = "2147965374"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {ff c1 0f b6 c9 44 0f b6 44 0d 00 44 00 c2 44 0f b6 ca 46 0f b6 54 0d 00 44 88 54 0d 00 46 88 44 0d 00 44 02 44 0d 00 45 0f b6 c0 46 0f b6 44 05 00 44 30 04 07 48 ff c0 49 39 c3}  //weight: 20, accuracy: High
        $x_10_2 = {c1 ea 02 48 8d 42 fe c6 45 f8 00 66 c7 45 f6 00 00 41 89 f1 41 c1 e9 14 4c 8d 05 11 fd 01 00 47 0f b6 0c 01 44 88 4d f9 41 89 f1 41 c1 e9 10 41 83 e1 0f 47 0f b6 0c 01 44 88 4d fa 41 89 f1 41 c1 e9 0c}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_GPKG_2147965710_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.GPKG!MTB"
        threat_id = "2147965710"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {89 44 24 24 8b 44 24 24 35 ef be ad de 89 44 24 28 8b 44 24 28 83 c0 ?? 89 44 24 20 8b 44 24 20 c1 e0 ?? 89 44 24 24 8b 44 24 24}  //weight: 5, accuracy: Low
        $x_2_2 = "sideload" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_GPKG_2147965710_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.GPKG!MTB"
        threat_id = "2147965710"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {75 2d ff 15 ?? ?? ?? 00 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 48 89 44 24 ?? c7 44 24 ?? 2e 64 6c 6c c6 44 24 ?? 00 48 8d 4c 24 ?? ff 15 ?? ?? ?? 00 b8 01 00 00 00 48 83 c4}  //weight: 5, accuracy: Low
        $x_2_2 = "DisableThreadLibraryCalls" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_AHA_2147965717_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.AHA!MTB"
        threat_id = "2147965717"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {01 d0 44 0f b6 d0 41 29 d2 49 63 c2 48 01 c8 0f b6 10 42 88 14 ?? 49 83 c1 ?? 49 81 f9 ?? ?? ?? ?? 88 18 75}  //weight: 30, accuracy: Low
        $x_20_2 = {42 02 44 14 20 0f b6 c0 0f b6 44 04 20 30 01 48 83 c1 ?? 48 39 ca 75}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_LRE_2147966961_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.LRE!MTB"
        threat_id = "2147966961"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0f b6 04 11 4c 8d ?? ?? ?? ?? ?? 42 8a 04 00 88 04 11 48 ff c1 48 83 f9 0c}  //weight: 10, accuracy: Low
        $x_1_2 = "Setup.banner.png" ascii //weight: 1
        $x_2_3 = "Wondershare Filmora Activator" ascii //weight: 2
        $x_3_4 = "CLRCreateInstance" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_VGA_2147967279_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.VGA!MTB"
        threat_id = "2147967279"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {21 d5 31 dd 48 c1 ef 20 01 e9 c1 c1 11 89 c5 01 d1 31 d5 8d 9c 1f ee ce bd c1 21 cd 31 c5 48 8b 7c 24 10 01 eb c1 c3 16 89 d5 01 cb 31 cd}  //weight: 2, accuracy: High
        $x_1_2 = "Migrate10Cache" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_VGB_2147967280_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.VGB!MTB"
        threat_id = "2147967280"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {66 0f 6d c1 66 0f 6d cc 66 0f 6f c1 66 0f 6c d4 66 0f fd c2 89 d8 ff c0 4d 89 e4 4d 89 ed 4d 89 f6 3d 34 09 3d 00 72 ee 48 83 c6 04 49 ff ca 88 c0 88 db 88 c9 75 cd}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_AHC_2147969829_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.AHC!MTB"
        threat_id = "2147969829"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8b 4c 24 24 83 e1 ?? 8b c9 48 8d ?? ?? ?? ?? ?? 0f b6 0c 0a 0f b6 44 04 50 33 c1 8b 4c 24 24 88 44 0c 50 eb}  //weight: 30, accuracy: Low
        $x_20_2 = {48 8b 8c 24 f0 00 00 00 48 03 c8 48 8b c1 8a 00 88 44 24 21 0f be 44 24 20 83 f8 ?? 7c}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_AHD_2147971241_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.AHD!MTB"
        threat_id = "2147971241"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {f2 0f 59 f5 f2 0f 58 f2 f2 0f 5e d6 0f 10 f0 f2 0f 59 c5 f2 0f 59 d5 f2 0f 58 d0}  //weight: 30, accuracy: High
        $x_20_2 = {f2 45 0f 59 ce f2 45 0f 59 ce f2 45 0f 59 f1 f2 0f 10 7c 24 10 f2 44 0f 59 f7}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_AC_2147972653_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.AC!MTB"
        threat_id = "2147972653"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {e8 25 f9 ff ff b8 ?? ?? 03 00 e8 3b f9 ff ff 31 c9 4c 8d 15 f2 06 00 00 4c 8d 0d 0b 07 00 00 48 29 c4 48 8d 44 24 50 48 89 85 e8 f9 ff ff 6a 06 41 58 48 89 c8 31 d2 48 8b bd e8 f9 ff ff 49 f7 f0 41 8a 04 12 41 32 04 09 88 04 0f 48 ff c1 48 81 f9 ?? ?? 03 00 75 da}  //weight: 2, accuracy: Low
        $x_1_2 = "gido" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_AD_2147972695_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.AD!MTB"
        threat_id = "2147972695"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {44 8b 44 24 ?? 45 85 c0 74 3d 31 c0 4c 8d 4c 24 ?? 48 8d 94 24 80 00 00 00 48 89 e9 48 89 44 24 20 ff 15 ?? ec 00 00 4c 8d 4c 24 ?? 41 b8 00 10 00 00 48 8d 94 24 80 00 00 00 48 89 f9 ff 15 ?? ed 00 00 85 c0 75 b9}  //weight: 2, accuracy: Low
        $x_1_2 = "snake.dll" ascii //weight: 1
        $x_1_3 = "-NoProfile -ExecutionPolicy Bypass -File \"%s" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_AE_2147972713_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.AE!MTB"
        threat_id = "2147972713"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8b 7c 24 70 03 7c 24 60 03 bc 24 80 00 00 00 39 fe 7d 26 48 8b 0b 48 83 f9 ff 74 36 48 63 d6 41 89 f8 45 31 c9 4c 01 e2 41 29 f0 ff 15 ?? ?? 06 00 85 c0 7e 1d 01 c6 eb d6}  //weight: 2, accuracy: Low
        $x_1_2 = "luaopen_lldb" ascii //weight: 1
        $x_1_3 = "libepsbase.dll" ascii //weight: 1
        $x_1_4 = "Sleep" ascii //weight: 1
        $x_1_5 = "VirtualProtect" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_Z_2147973542_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.Z!MTB"
        threat_id = "2147973542"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {13 fe e8 2c a3 a8 e3 2a f7 b7 e4 24 7a 13 f1 e3 2a df bf 2a 17 bb 2a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_ZD_2147973546_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.ZD!MTB"
        threat_id = "2147973546"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {49 8d 04 1c 40 88 f1 8a 10 49 8d 44 1d 00 31 d1 88 08 40 0f b6 c6 d1 f8 88 c1 83 f1 b8 40 80 e6 01 40 88 ce 0f 44 f0 48 ff c3 31 d6 eb 83}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_AHE_2147974541_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.AHE!MTB"
        threat_id = "2147974541"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8b 4c 24 10 8b 44 24 20 48 33 c1 4a 63 14 08 c7 44 24 ?? ?? ?? ?? ?? 49 03 d1 c7 44 24 ?? ?? ?? ?? ?? 8b 4c 24 10 8b 44 24 20 33 c8 39 0a 0f}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_NGT_2147974736_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.NGT!MTB"
        threat_id = "2147974736"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {46 89 4c 02 10 45 8b 4c 16 fc 46 89 4c 02 14 45 8b 0c 16 46 89 4c 02 18 48 83 c0 02 48 83 c2 20 48 39 c1 75}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_AF_2147974826_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.AF!MTB"
        threat_id = "2147974826"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {48 8b 44 24 50 48 3b 44 24 58 74 05 48 89 44 24 58 48 8d 54 24 50 48 8d 4d e0 e8 ?? ?? 00 00 84 c0 74 0f 48 8b 5c 24 50 48 8b 74 24 58 48 3b de 75 4b b9 88 13 00 00 ff 15 ?? ?? 00 00 ff c7 83 ff 1e 7c bc}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_KLX_2147975765_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.KLX!MTB"
        threat_id = "2147975765"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {4c 8b d8 b8 4d 5a 00 00 66 41 39 03 75 74 49 63 4b 3c 49 03 cb 81 39 50 45 00 00 75}  //weight: 2, accuracy: High
        $x_1_2 = "hijack_log.txt" ascii //weight: 1
        $x_1_3 = "target_function_name_here" ascii //weight: 1
        $x_1_4 = "LdrFastFailInLoaderCallout" ascii //weight: 1
        $x_1_5 = "LdrGetDllFullName" ascii //weight: 1
        $x_1_6 = "Func_WinHttpReadData" ascii //weight: 1
        $x_1_7 = "Func_WinHttpConnect" ascii //weight: 1
        $x_1_8 = "Func_WinHttpSendRequest" ascii //weight: 1
        $x_1_9 = "Func_WinHttpOpenRequest" ascii //weight: 1
        $x_1_10 = "Func_WinHttpOpen" ascii //weight: 1
        $x_1_11 = "Func_WinHttpGetIEProxyConfigForCurrentUser" ascii //weight: 1
        $x_1_12 = "winhttp.dll" ascii //weight: 1
        $x_1_13 = "ShellExecuteExW" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_MKA_2147975998_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.MKA!MTB"
        threat_id = "2147975998"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_35_1 = {45 0f b6 c7 41 80 ef 61 c1 c9 0d 41 8a c0 40 2a c5 41 80 ff 19 0f b6 d0 41 0f 47 d0 4d 03 cd 0f b6 c2 33 c8 45 8a 39 45 84 ff}  //weight: 35, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_MKA_2147975998_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.MKA!MTB"
        threat_id = "2147975998"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_35_1 = {45 89 c3 41 89 c0 44 89 ca 44 89 c0 c1 e2 0b c1 e8 13 44 31 ca 44 31 c0 45 89 d1 31 d0 c1 ea 08 45 89 da 31 d0 30 01 48 83 c1 01 48 39 cb}  //weight: 35, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_MKA_2147975998_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.MKA!MTB"
        threat_id = "2147975998"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 05 16 10 00 00 8b 08 81 f1 48 85 c0 48 b9 00 00 00 00 48 0f 45 c1 48 83 c4 28}  //weight: 20, accuracy: High
        $x_15_2 = {48 8d 44 24 40 48 89 44 24 28 48 8d 44 24 40 48 89 44 24 28 48 8d 4c 24 40 48 89 4c 24 28 48 8b 54 24 48 66}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_MKA_2147975998_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.MKA!MTB"
        threat_id = "2147975998"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c7 45 bc 19 c0 7e fa c7 45 c0 4d 60 dd 9b c7 45 c4 89 00 29 aa c7 45 c8 ad 26 f2 5f c7 45 cc db bf c1 c0 c7 45 d0 88 d1 9a 55}  //weight: 20, accuracy: High
        $x_15_2 = {b9 98 f3 01 10 c7 45 f4 68 74 74 70 8d 75 f4 c7 45 f8 73 76 63 00 c7 45 e8 57 65 62 20 ba 20 00 00 00 c7 45 ec 53 65 72 76 2b f1 c7 45 f0 69 63 65 00}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_FMX_2147976378_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.FMX!MTB"
        threat_id = "2147976378"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {42 88 14 30 ff d3 89 c2 49 0f af d4 48 c1 ea 22 8d 14 92 29 d0 8d 50 01}  //weight: 1, accuracy: High
        $x_1_2 = "Loadchromatic" ascii //weight: 1
        $x_1_3 = "ProgramData\\goufu.txt" ascii //weight: 1
        $x_1_4 = "CheckRemoteDebuggerPresent" ascii //weight: 1
        $x_1_5 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_6 = "GetCurrentProcess" ascii //weight: 1
        $x_1_7 = "InitAPICalls" ascii //weight: 1
        $x_2_8 = "DecryptChunk" ascii //weight: 2
        $x_1_9 = "encrypted_MyCustomParam123" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_A_2147978154_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.A!MTB"
        threat_id = "2147978154"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_35_1 = {c7 04 37 76 76 61 53 83 c4 0c c7 44 37 04 2e 62 69 6e c6 44 3e 08 00 83 7d e4 0f 8d 45 d0}  //weight: 35, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_A_2147978154_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.A!MTB"
        threat_id = "2147978154"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {8b 4c 24 08 0f b6 14 01 89 d1 88 d5 80 c1 bf 80 cd 20 80 f9 1a 0f b6 cd 0f 43 ca 0f b6 14 07 40}  //weight: 30, accuracy: High
        $x_3_2 = "HS_KILLAV_MODE" ascii //weight: 3
        $x_2_3 = "[boot] start[boot] modpath_lenHS_HOST_DIR" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_A_2147978154_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.A!MTB"
        threat_id = "2147978154"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "Change export function %1.%2!S! ordinal from %3!u! to %4!u!." ascii //weight: 30
        $x_20_2 = "Export function %1!S!%!#%2!u! could not be found." ascii //weight: 20
        $x_10_3 = "Unable to create hook for export function %1.#%2!u!. Status = %3!S!." ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_D_2147978856_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.D!MTB"
        threat_id = "2147978856"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {48 8b 4c 24 30 c6 04 01 48 b8 01 00 00 00 48 6b c0 01 48 8b 4c 24 30 c6 04 01 83 b8 01 00 00 00 48 6b c0 02 48 8b 4c 24 30 c6 04 01 e4 b8 01 00 00 00 48 6b c0 03 48 8b 4c 24 30 c6 04 01 f0}  //weight: 30, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_E_2147980364_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.E!MTB"
        threat_id = "2147980364"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {0f b6 04 01 48 8b 4c 24 60 8b 54 24 34 44 0f b6 04 11 41 31 c0 44 88 04 11 8b 44 24 34 83 c0 ?? 89 44 24 34 eb}  //weight: 30, accuracy: Low
        $x_20_2 = {8b 54 24 4c 41 89 d0 41 83 c0 ?? 44 89 44 24 4c 89 d2 88 04 11 8b 44 24 44 83 c0 ?? 89 44 24 44 eb}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_L_2147980604_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.L!MTB"
        threat_id = "2147980604"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {41 8b c0 4d 8d 49 01 33 c2 c1 e2 05 41 03 c0 45 0f be 41 ff 03 d0 45 85 c0 75 ?? 81 fa ae 7c ab a3 75 ?? 41 0f b7 02 8b 5c 85 00 48 03 de}  //weight: 20, accuracy: Low
        $x_10_2 = {8b ca 4d 8d 40 01 33 c8 c1 e0 05 03 ca 41 0f be 50 ff 03 c1 85 d2}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_B_2147980612_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.B!MTB"
        threat_id = "2147980612"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "__ProxyDll_PayloadEntryPoint" ascii //weight: 40
        $x_30_2 = "__ProxyDll_PatchUPXOEP" ascii //weight: 30
        $x_20_3 = "__ProxyDLL_PatchRegion" ascii //weight: 20
        $x_10_4 = "__ProxyDLL_ShimModule" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_F_2147981451_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.F!MTB"
        threat_id = "2147981451"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 8b c1 83 e0 ?? 8a 84 10 ?? ?? ?? 00 32 84 11 ?? ?? ?? 00 88 44 0c 20 48 03 cb 48 83 f9 ?? 72}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_MZL_2147982059_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.MZL!MTB"
        threat_id = "2147982059"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {64 62 67 65 6e 67 2e 64 6c 6c 00 44 65 62 75 67 43 72 65 61 74 65 00 00 00 00 f0 f4 01 00 00 00 00 00 00 00 00 00 a8 f7 01}  //weight: 1, accuracy: High
        $x_1_2 = {48 83 ec 28 b9 30 00 00 00 e8 42 6b 00 00 48 8d 0d 5b 6a 01 00 48 89 00 48 89 40 08 48 89 40 10 66 c7 40 18 01 01 48 89 05 93}  //weight: 1, accuracy: High
        $x_1_3 = {55 8b ec f6 45 08 01 56 8b f1 c7 06 6c 2e 01 10 74 0b 6a 04 56 e8 11 04 00 00 83 c4 08 8b c6 5e}  //weight: 1, accuracy: High
        $x_1_4 = {64 74 66 62 61 73 65 2e 64 6c 6c 00 3f 3f 30 4c 6f 67 4d 65 73 73 61 67 65 40 6c 6f 67 67 69 6e 67 40 40 51 45 41 41 40 50 45 42 44 48 48 40 5a 00 3f 3f 31 4c 6f 67}  //weight: 1, accuracy: High
        $x_1_5 = {63 6f 6d 73 76 63 73 2e 64 6c 6c 00 00 00 00 00 55 6e 6b 6e 6f 77 6e 20 65 78 63 65 70 74 69 6f 6e 00 00 00 00 00 00 00 62 61 64 20 61 72 72 61 79 20 6e}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_DllHijack_MZM_2147982060_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.MZM!MTB"
        threat_id = "2147982060"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {66 c7 84 24 80 00 00 00 2d 00 66 c7 84 24 82 00 00 00 6b 00 66 c7 84 24 84 00 00 00 65 00 66 c7 84 24 86 00 00 00 79 00 66 c7 84 24 88 00 00 00 3a 00}  //weight: 1, accuracy: High
        $x_1_2 = {66 c7 84 24 90 00 00 00 2d 00 66 c7 84 24 92 00 00 00 6c 00 66 c7 84 24 94 00 00 00 6f 00 66 c7 84 24 96 00 00 00 67 00 66 c7 84 24 98 00 00 00 3a 00 66 c7 84 24 9a 00 00 00 00 00 66 c7 84 24 b0 00 00 00 2f 00 66 c7 84 24 b2 00 00 00 6c 00 66 c7 84 24 b4 00 00 00 6f 00 66 c7 84 24 b6 00 00 00 67 00 66 c7 84 24 b8 00 00 00 3a 00 66 c7 84 24 ba 00 00 00 00 00 41 bd}  //weight: 1, accuracy: High
        $x_1_3 = {48 83 ec 18 65 48 8b 04 25 60 00 00 00 48 89 5c}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_AA_2147982741_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.AA!MTB"
        threat_id = "2147982741"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {44 8d 40 fc 42 81 34 01 ?? ?? ?? ?? 41 89 c0 83 c0 04 39 c2 73}  //weight: 11, accuracy: Low
        $x_9_2 = {49 89 c0 41 83 e0 ?? 47 0f b6 04 01 44 30 04 ?? 48 83 c0 01 39 d0 72}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_G_2147983791_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.G!MTB"
        threat_id = "2147983791"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {0f b6 04 01 48 8b 4c 24 60 8b 54 24 34 44 0f b6 04 11 41 31 c0 44 88 04 11 8b 44 24 34 83 c0 01 89 44 24 34 eb}  //weight: 30, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_AR_2147983995_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.AR!MTB"
        threat_id = "2147983995"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 33 c8 48 8b e9 48 c1 ed ?? 48 33 e9 48 8b c5 49 0f af c1 48 c1 e8 ?? 42 30 04 02 48 ff c2 48 3b d3 72}  //weight: 10, accuracy: Low
        $x_6_2 = "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ [%lu:%lu] %s" ascii //weight: 6
        $x_4_3 = "\\Microsoft\\Windows\\DiskCleanup\\SilentCleanup\" /I" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_AY_2147984036_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.AY!MTB"
        threat_id = "2147984036"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {32 c1 0f b6 4d ?? 32 c2 8a 55 ?? 32 c3 32 45 ?? 88 8e ?? ?? ?? ?? 32 45 ?? 0f b6 4d ?? 88 96 ?? ?? ?? ?? 88 8e ?? ?? ?? ?? 88 86 ?? ?? ?? ?? 46 83 fe ?? 0f 8c}  //weight: 5, accuracy: Low
        $x_4_2 = {80 f2 1b 8a c3 32 c2 32 c1 32 45 ?? 8a 8e ?? ?? ?? ?? 32 45 ?? 88 45 ?? 8a c1 02 c0 84 c9}  //weight: 4, accuracy: Low
        $x_1_3 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_GW_2147984107_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.GW!MTB"
        threat_id = "2147984107"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 8d 3c 08 48 ff c1 45 31 c0 49 83 f8 ?? 0f 84 ?? ?? ?? ?? 46 8a 8c 04 ?? ?? ?? ?? 46 32 0c 02 49 ff c0 41 80 f9 89}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_LA_2147985481_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.LA!MTB"
        threat_id = "2147985481"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {03 f9 89 7d f4 c7 45 d0 70 02 00 00 8b 7d d0 4f 81 c7 00 70 01 08 47 89 7d d0 8b 5d f8 81 f3 28 a8 3b 31 f7 db 43}  //weight: 20, accuracy: High
        $x_10_2 = {8b 4d f4 8b 5d e4 13 cb 89 4d e4 8b 45 d0 f7 d8 89 45 d0 c7 45 c8 00 7d 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllHijack_GY_2147985802_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllHijack.GY!MTB"
        threat_id = "2147985802"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllHijack"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8a 04 01 32 44 24 ?? 8a 4c 24 ?? d2 c8 32 44 24 ?? 02 44 24 ?? 0f b6 c8 f6 d8 80 7c 24 ?? ?? 0f b6 c0 0f 45 c1 8a 4c 24 ?? 30 c1 88 4c 24 ?? 48 8b 4c 24 ?? 48 8b 94 24 ?? ?? ?? ?? 88 04 11 4c 8b 84 24 ?? ?? ?? ?? 49 ff c0}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

