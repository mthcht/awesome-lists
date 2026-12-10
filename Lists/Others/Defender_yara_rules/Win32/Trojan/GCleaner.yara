rule Trojan_Win32_GCleaner_CC_2147848018_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.CC!MTB"
        threat_id = "2147848018"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {6a 0b ff d7 6a 0c 8b d8 ff d7 8b 4e 20 8b f8 8d 44 24 10 50 51 ff 15 68 55 48 00 8b 44 24 1c 2b 44 24 14 8b 56 74 2b c7 40 52 99 2b c2 d1 f8 50 8b 44 24 20 2b 44 24}  //weight: 2, accuracy: High
        $x_2_2 = {e8 96 ed ff ff 85 c0 74 1e 68 f0 c9 49 00 8d 54 24 18 52 8d 44 24 20 50 e8 4e 2a 00 00 83 c4 0c c6 44 24 24 02 eb 1c 68 1c ca 49}  //weight: 2, accuracy: High
        $x_1_3 = {d6 9e 74 0e a5 e4 e6 fc 43 35 7a 0c 6d 20 15 a6 68 37 b3 bb 28 b7 67 62 4e 34 48 61 4b 71 f5 0a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_BJ_2147848233_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.BJ!MTB"
        threat_id = "2147848233"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {55 8b ec 56 ff 15 1c e5 46 00 8b 75 14 6a 00 6a 00 56 ff 15 ac e4 46 00 56 ff 15 b0 e4 46 00 e9}  //weight: 5, accuracy: High
        $x_5_2 = {55 8b ec 56 ff 15 f8 e4 46 00 8b 75 14 6a 00 6a 00 56 ff 15 90 e4 46 00 56 ff 15 94 e4 46 00 e9}  //weight: 5, accuracy: High
        $x_5_3 = {55 8b ec 56 8b 75 14 56 ff 15 00 b0 46 00 56 e8 e2 26 04 00 e9}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win32_GCleaner_BK_2147848234_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.BK!MTB"
        threat_id = "2147848234"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {55 8b ec 8b 45 14 50 e8 ?? 3b 04 00 e9}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_GJU_2147849238_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.GJU!MTB"
        threat_id = "2147849238"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {55 8b ec 83 ec 0c 53 56 57 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 89 45 f8 8b 45 14 50 ff 15 ?? ?? ?? ?? e9}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_BM_2147849582_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.BM!MTB"
        threat_id = "2147849582"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {55 8b ec 6a 00 e8 [0-4] 8b 45 14 50 ff 15 [0-4] e9}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_BN_2147849583_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.BN!MTB"
        threat_id = "2147849583"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {55 8b ec 56 68 28 db 46 00 ff 15 e0 b0 46 00 e9}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_BO_2147849616_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.BO!MTB"
        threat_id = "2147849616"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {55 8b ec 83 ec 0c 53 56 57 8b 45 14 50 e8 4e 54 04 00 e9}  //weight: 5, accuracy: High
        $x_5_2 = {ec 83 ec 0c 53 56 57 8b 45 14 50 e8 02 54 04 00 e9}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win32_GCleaner_BO_2147849616_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.BO!MTB"
        threat_id = "2147849616"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {55 8b ec 56 8b 75 14 57 56 e8 [0-4] 6a 19 6a 14 6a 0b 6a 0a 68 [0-4] ff 15 [0-4] e9}  //weight: 5, accuracy: Low
        $x_5_2 = {0c 53 56 57 8b 45 14 50 e8 d2 53 04 00 e9}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win32_GCleaner_CA_2147851283_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.CA!MTB"
        threat_id = "2147851283"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {55 8b ec 83 ec 0c 53 56 57 68 34 19 47 00 68 04 01 00 00 ff 15 c0 f2 46 00 e9}  //weight: 5, accuracy: High
        $x_5_2 = {55 8b ec 83 ec 0c 53 56 57 8b 45 14 50 e8 ?? 4d 04 00 e9}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win32_GCleaner_AGC_2147905084_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.AGC!MTB"
        threat_id = "2147905084"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {33 d2 8b 4e 10 f7 f3 8a 9a ac 9c 43 00 8b 56 14 88 5d f0 3b ca}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_AGC_2147905084_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.AGC!MTB"
        threat_id = "2147905084"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {6a 01 0f 43 45 bc 6a 00 6a 03 ff 73 40 ff 73 3c 6a 50 50 56 ff 15}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_ASGE_2147912024_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.ASGE!MTB"
        threat_id = "2147912024"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {33 ed 8b 44 24 ?? 33 4c 24 ?? 03 44 24 ?? 33 c1 c7 05 ?? ?? ?? ?? ee 3d ea f4 81 3d ?? ?? ?? ?? 13 02 00 00 89 4c 24 ?? 89 44 24 ?? 75}  //weight: 4, accuracy: Low
        $x_1_2 = {81 fe 38 71 20 00 7f 09 46 81 fe 72 f6 04 00 7c}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_AGN_2147913607_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.AGN!MTB"
        threat_id = "2147913607"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {33 c0 80 b0 a0 bb 42 00 2e 40 83 f8 0f 72 f3 b9 a0 bb 42 00}  //weight: 1, accuracy: High
        $x_1_2 = {8b ec 83 ec 08 a1 18 a0 42 00 33 c5 89 45 fc 64 a1 2c 00 00 00 c7 45 f8 5a 59 41 2e 8b 08 a1 78 bc 42 00 3b 81}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_AGN_2147913607_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.AGN!MTB"
        threat_id = "2147913607"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0f 28 0d d0 5b 43 00 66 0f ef c8 0f 11 0d 20 ac 43 00 0f 1f 80 00 00 00 00 80 b0 20 ac 43 00 2e 40 83 f8 12}  //weight: 2, accuracy: High
        $x_2_2 = {0f 10 05 04 ac 43 00 b8 10 00 00 00 0f 28 0d d0 5b 43 00 66 0f ef c8 0f 11 0d 04 ac 43 00 80 b0 04 ac 43 00 2e 40 83 f8 1a}  //weight: 2, accuracy: High
        $x_1_3 = "/f & erase" ascii //weight: 1
        $x_1_4 = "/c taskkill /im" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_MKV_2147915195_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.MKV!MTB"
        threat_id = "2147915195"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {c1 e8 05 89 45 70 8b 45 70 03 85 6c fe ff ff 8b 95 88 fe ff ff 03 d6 33 c2 33 c7 2b d8 8b c3 c1 e8 05 c7 05 ?? ?? ?? ?? ee 3d ea f4 89 45 70 8b}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_AGE_2147915411_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.AGE!MTB"
        threat_id = "2147915411"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f 28 0d b0 98 43 00 66 0f ef c8 0f 11 09 0f 1f 40 00 80 34 08 2e 40 83 f8 1c}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_AGE_2147915411_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.AGE!MTB"
        threat_id = "2147915411"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {83 7d c4 10 8d 45 b0 6a 01 0f 43 45 b0 6a 00 6a 03 ff 73 40 ff 73 3c 6a 50 50 57 ff 15}  //weight: 2, accuracy: High
        $x_1_2 = {50 8b 03 03 47 28 68 e8 03 00 00 50 ff b5 c4 fe ff ff ff 15 ?? ?? ?? ?? 8b 95 e0 fe ff ff 01 13 89 85 b4 fe ff ff 8b 06 8b c8 2b 0b 81 f9 e8}  //weight: 1, accuracy: Low
        $x_5_3 = "185.156.73.73" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_AZZ_2147915702_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.AZZ!MTB"
        threat_id = "2147915702"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {c1 e8 05 89 45 70 8b 45 70 8b 8d c8 fe ff ff 03 c7 03 cb 33 c1 33 c6 29 85 c0 fe ff ff 8b 85 c0 fe ff ff c1 e8 05 c7 05 ?? ?? ?? ?? ee 3d ea f4 89 45 70}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_ASGH_2147915768_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.ASGH!MTB"
        threat_id = "2147915768"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {03 c6 30 08 83 fb 0f 75}  //weight: 5, accuracy: High
        $x_5_2 = {81 fe 8e 40 00 00 7e 0c 81 bd ?? e3 ff ff d7 be f5 00 75 09 46 81 fe d2 7e 68 00 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_BAZ_2147915839_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.BAZ!MTB"
        threat_id = "2147915839"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {c1 e8 05 c7 05 14 7b 81 02 ee 3d ea f4 89 45 70 8b 85 70 fe ff ff 01 45 70 8b b5 78 fe ff ff 8b 8d 80 fe ff ff 03 8d 78 fe ff ff c1 e6 04 03 b5 64 fe ff ff 33 f1 81 3d ?? ?? ?? ?? 03 0b 00 00 75}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_ROE_2147916144_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.ROE!MTB"
        threat_id = "2147916144"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 85 f4 fb ff ff 8a 8d f8 fb ff ff 03 c6 30 08 83 fb 0f 75 16 57 8d 85 fc fb ff ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_AMAP_2147916200_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.AMAP!MTB"
        threat_id = "2147916200"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {03 c6 30 08 83 fb 0f 75 ?? 57 57 57 57 ff 15 ?? ?? ?? ?? 46 3b f3 7c}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_BAW_2147916368_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.BAW!MTB"
        threat_id = "2147916368"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8b 45 08 8a 4d fc 03 c2 30 08 42 3b d6 7c ?? 5f 83 fe 2d 75}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PAFL_2147919299_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PAFL!MTB"
        threat_id = "2147919299"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {8b 45 f8 83 c0 46 89 45 fc 83 6d fc 0a 83 6d fc 3c 8b 45 08 8a 4d fc 03 c7 30 08 47 3b fb 7c}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_MFT_2147919647_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.MFT!MTB"
        threat_id = "2147919647"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {56 83 65 fc 00 8d 75 fc e8 ?? ?? ?? ?? 8b 45 08 8a 4d fc 30 0c 38 47 3b fb 7c}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_MFB_2147919740_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.MFB!MTB"
        threat_id = "2147919740"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {8d 14 07 8b 44 24 18 c1 e8 05 89 44 24 10 8b 44 24 10 33 ca 03 c5 33 c1 81 3d ?? ?? ?? ?? 13 02 00 00 c7 05 ?? ?? ?? ?? ee 3d ea f4 89 44 24 10 0f 85}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_MFC_2147919821_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.MFC!MTB"
        threat_id = "2147919821"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {56 83 a5 f8 f7 ff ff 00 8d b5 f8 f7 ff ff e8 ?? ?? ?? ?? 8a 85 f8 f7 ff ff 30 04 3b 83 7d 08 0f 75}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_UFF_2147919912_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.UFF!MTB"
        threat_id = "2147919912"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {56 83 a5 f8 f7 ff ff 00 8d b5 f8 f7 ff ff e8 ?? ?? ?? ?? 8b 85 f4 f7 ff ff 8a 8d f8 f7 ff ff 30 0c 38 83 fb 0f 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_KGF_2147920084_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.KGF!MTB"
        threat_id = "2147920084"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {03 d0 8b 44 24 1c c1 e8 05 89 44 24 18 8b 44 24 18 03 44 24 3c 33 ca 33 c1 81 3d ?? ?? ?? ?? 13 02 00 00 c7 05 ?? ?? ?? ?? ee 3d ea f4 89 44 24 18 0f 85}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_KAA_2147920162_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.KAA!MTB"
        threat_id = "2147920162"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8a 8d f8 f7 ff ff 8b 85 f4 f7 ff ff 30 0c 38 83 fb 0f}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_AMAJ_2147920203_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.AMAJ!MTB"
        threat_id = "2147920203"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8b 85 d8 f7 ff ff 30 14 38 83 fb 0f 75 ?? 8d 85 ?? ?? ff ff 50 8d 8d ?? ?? ff ff 51 ff 15 ?? ?? ?? ?? 47 3b fb 7c}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_KGQ_2147920233_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.KGQ!MTB"
        threat_id = "2147920233"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {03 d0 8b 44 24 18 c1 e8 05 89 44 24 14 8b 44 24 14 03 44 24 34 33 ca 33 c1 81 3d ?? ?? ?? ?? 13 02 00 00 c7 05 ?? ?? ?? ?? ee 3d ea f4 89 44 24 14 0f 85}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_CZ_2147920331_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.CZ!MTB"
        threat_id = "2147920331"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8b c6 c1 e8 05 89 44 24 ?? 8b 44 24 ?? 01 44 24 ?? 8b 54 24 ?? 03 54 24 ?? c1 e6 04 03 74 24 ?? 33 f2}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_ARR_2147920367_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.ARR!MTB"
        threat_id = "2147920367"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8a 95 dc f3 ff ff 8b 85 d8 f3 ff ff 30 14 38 83 fb 0f 75 25}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_MKQ_2147920563_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.MKQ!MTB"
        threat_id = "2147920563"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8a 95 dc fb ff ff 8b 85 d8 fb ff ff 30 14 38 83 fb 0f 75 11}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_MKR_2147920635_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.MKR!MTB"
        threat_id = "2147920635"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8a 95 dc f7 ff ff 8b 85 d8 f7 ff ff 30 14 38 83 fb 0f 75 ?? 68 ?? ?? ?? ?? 6a 00 6a 00 6a 00 ff 15}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_XCZ_2147920704_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.XCZ!MTB"
        threat_id = "2147920704"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {03 d0 8b 45 f0 c1 e8 05 89 45 f4 8b 45 f4 03 45 d8 33 ca 33 c1 81 3d ?? ?? ?? ?? 13 02 00 00 c7 05 ?? ?? ?? ?? ee 3d ea f4 89 45 f4 0f 85}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_XCC_2147920705_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.XCC!MTB"
        threat_id = "2147920705"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8a 95 dc fb ff ff 8b 85 d8 fb ff ff 30 14 38 83 fb 0f 75 22}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_XCB_2147920764_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.XCB!MTB"
        threat_id = "2147920764"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {03 d0 8b 45 f0 c1 e8 05 89 45 f4 8b 45 f4 03 45 dc 33 ca 33 c1 81 3d ?? ?? ?? ?? 13 02 00 00 c7 05 ?? ?? ?? ?? ee 3d ea f4 89 45 f4 0f 85}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_ASGI_2147920859_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.ASGI!MTB"
        threat_id = "2147920859"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {30 14 38 83 fb 0f 75}  //weight: 5, accuracy: High
        $x_5_2 = {ff d7 c7 05 ?? ?? ?? 00 98 ac 58 ec 89 1d ?? ?? ?? 00 46 81 fe}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_GNX_2147920923_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.GNX!MTB"
        threat_id = "2147920923"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {30 14 38 83 fe ?? ?? ?? 8b 85 ?? ?? ?? ?? 6a 00 50 ff 15}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_WRA_2147920952_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.WRA!MTB"
        threat_id = "2147920952"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8d 14 03 8b 45 f0 c1 e8 05 89 45 f8 8b 45 f8 03 45 d8 33 ca 33 c1 81 3d ?? ?? ?? ?? 13 02 00 00 c7 05 ?? ?? ?? ?? ee 3d ea f4 89 45 f8 0f 85}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_EEE_2147921031_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.EEE!MTB"
        threat_id = "2147921031"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8d b5 d4 f7 ff ff c7 85 d4 f7 ff ff 00 00 00 00 e8 ?? ?? ?? ?? 8a 95 d4 f7 ff ff 8b 85 dc f7 ff ff 8b b5 d8 f7 ff ff 30 14 30 83 7d 0c 0f 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_KAB_2147921806_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.KAB!MTB"
        threat_id = "2147921806"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {03 d0 8b 45 ?? c1 e8 ?? 89 45 ?? 8b 45 ?? 03 45 ?? 33 ca 33 c1 81 3d ?? ?? ?? ?? 13 02 00 00 c7 05 ?? ?? ?? ?? ?? ?? ?? ?? 89 45 ?? 0f 85}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_SHV_2147933133_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.SHV!MTB"
        threat_id = "2147933133"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {eb 08 0f 0a 42 00 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_FZK_2147937723_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.FZK!MTB"
        threat_id = "2147937723"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 c0 8b 55 ec 01 13 8b 55 d4 03 55 ac 03 55 ec 03 c2 ba 89 15 00 00 03 d0 81 ea 89 15 00 00 31 13 83 45 ?? 04 83 c3 04 8b 45 ec 3b 45 dc 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_UDP_2147938274_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.UDP!MTB"
        threat_id = "2147938274"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {5a 2b d0 31 13 83 45 ec 04 83 c3 04 8b 45 ec 3b 45 dc 72 bc}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_SAGL_2147938678_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.SAGL!MTB"
        threat_id = "2147938678"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b c8 c1 e9 1e 33 c8 69 c1 ?? ?? ?? ?? 03 c6 89 84 b5 ?? ?? ?? ?? 46 3b f2 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_SPGK_2147939189_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.SPGK!MTB"
        threat_id = "2147939189"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {33 c0 8b 55 ec 01 13 8b 75 d4 03 75 ac 03 75 ec 03 f0 bf 89 15 00 00 6a 00 e8 ?? ?? ?? ?? 03 fe 81 ef 89 15 00 00 03 c7 50 6a 00 e8 ?? ?? ?? ?? 5a 2b d0 31 13 83 45 ec 04 6a 00 e8 ?? ?? ?? ?? 83 c0 04 01 c3 8b 45 ec 3b 45 dc 72}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_SCP_2147942171_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.SCP!MTB"
        threat_id = "2147942171"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {20 20 20 00 20 20 20 20 00 50 0a 00 00 10 00 00 00 7a 04 00 00 10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 e0 2e 72 73 72 63 00 00 00 40 69 3c 00 00 60 0a 00 00 60 27 00 00 8a 04 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 c0 2e 69 64 61 74 61 20 20}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_AQ_2147943979_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.AQ!MTB"
        threat_id = "2147943979"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 c0 8b 55 ec 01 13 8b 75 d4 03 75 a4 03 75 ec 03 f0 bf ?? ?? 00 00 6a 00 e8 ?? ?? ?? ?? 03 fe 81 ef ?? ?? 00 00 2b f8 31 3b 83 45 ec 04 83 c3 04 8b 45 ec 3b 45 dc 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_AR_2147944369_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.AR!MTB"
        threat_id = "2147944369"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {03 fe 81 ef ?? ?? 00 00 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 31 3b 83 45 ec 04 83 c3 04 8b 45 ec 3b 45 dc 72}  //weight: 4, accuracy: Low
        $x_1_2 = {33 c0 8b 55 ec 01 13 8b 75 d4 03 75 a4 03 75 ec 03 f0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PGGC_2147944941_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGGC!MTB"
        threat_id = "2147944941"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 c0 01 1e 8b 7d d8 03 7d a4 03 fb 03 f8 c7 45 b8 89 15 00 00 6a 00 e8 ?? ?? ?? ?? 03 7d b8 81 ef 89 15 00 00 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 31 3e 83 c3 04 83 c6 04 3b 5d e0 72 ba}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_SPZR_2147949696_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.SPZR!MTB"
        threat_id = "2147949696"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {33 c0 01 1e 8b 7d d8 03 7d a4 03 fb 03 f8 c7 45 b8 ?? ?? ?? ?? 6a 00 e8 01 3b fa ff 03 7d b8 81 ef ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 31 3e 83 c3 04 83 c6 04 3b 5d e0 72}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_KGG_2147954940_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.KGG!MTB"
        threat_id = "2147954940"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {2b f8 03 f7 6a 00 ?? ?? ?? ?? ff 2b f0 8b 45 e0 31 30 83 c3 04 83 45 e0 04 3b 5d dc 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PGGL_2147957584_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGGL!MTB"
        threat_id = "2147957584"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 ff 01 1e b8 8a a5 08 00 03 45 c4 03 c3 03 c7 89 45 b0 c7 45 a0 16 19 00 00 6a 00 e8 ?? ?? ?? ?? 8b 55 b0 03 55 a0 81 ea 16 19 00 00 2b d0 03 d7 52 6a 00 e8 ?? ?? ?? ?? 5a 2b d0 03 fa 6a 00 e8 ?? ?? ?? ?? 2b f8 31 3e 83 c3 04 83 c6 04 3b 5d c8 72 ac}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PGGL_2147957584_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGGL!MTB"
        threat_id = "2147957584"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 ff 01 33 b8 8a a5 08 00 03 45 d0 03 c6 03 c7 89 45 bc c7 45 ac b2 84 31 00 6a 00 e8 ?? ?? ?? ?? 8b 55 bc 03 55 ac 81 ea b2 84 31 00 2b d7 03 c2 50 6a 00 e8 ?? ?? ?? ?? 5a 2b d0 52 6a 00 e8 ?? ?? ?? ?? 5a 2b d0 31 13 83 c6 04 83 c3 04 3b 75 d4 72 ac}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PGGE_2147957850_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGGE!MTB"
        threat_id = "2147957850"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 f6 01 1f b8 8a a5 08 00 03 45 c4 03 c3 03 c6 89 45 b0 c7 45 a0 16 19 00 00 6a 00 e8 ?? ?? ?? ?? 8b 55 b0 03 55 a0 81 ea 16 19 00 00 2b d0 03 d6 52 6a 00 e8 ?? ?? ?? ?? 5a 2b d0 03 d6 52 6a 00 e8 ?? ?? ?? ?? 5a 2b d0 03 f2 6a 00 e8 ?? ?? ?? ?? 2b f0 31 37 83 c3 04 83 c7 04 3b 5d c8 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_KXP_2147958159_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.KXP!MTB"
        threat_id = "2147958159"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {03 fb 03 f8 c7 45 a4 16 19 00 00 6a 00 e8 ?? ?? ?? ?? 03 7d a4 81 ef 16 19 00 00 2b f8 31 3e 83 c3 04 83 c6 04 3b 5d c8 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_KXZ_2147958330_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.KXZ!MTB"
        threat_id = "2147958330"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {03 fa 03 fb 03 f8 c7 45 a4 16 19 00 00 6a 00 e8 ?? ?? ?? ?? 03 7d a4 81 ef 16 19 00 00 2b f8 6a 00 e8 ?? ?? ?? ?? 03 f8 31 3e 83 c3 04 83 c6 04 3b 5d c8 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_STR_2147958571_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.STR!MTB"
        threat_id = "2147958571"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {03 fa 03 fb 03 f8 c7 45 a8 16 19 00 00 6a 00 e8 ?? 76 fa ff 03 7d a8 81 ef ?? 19 00 00 2b f8 6a 00 e8 ?? 76 fa ff 2b f8 6a 00 e8 ?? 76 fa ff 03 f8 31 3e 83 c3 04 83 c6 04 3b 5d cc 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_GGR_2147958804_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.GGR!MTB"
        threat_id = "2147958804"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {03 fa 03 fb 03 f8 c7 45 a8 16 19 00 00 6a 00 e8 ?? ?? ?? ?? 03 7d a8 81 ef 16 19 00 00 2b f8 31 3e 83 c3 04 83 c6 04 3b 5d ?? 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PGGF_2147958991_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGGF!MTB"
        threat_id = "2147958991"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 c0 01 1e ba 8a a5 08 00 8b 7d c8 03 fa 03 fb 03 f8 c7 45 a8 39 19 00 00 6a 00 e8 ?? ?? ?? ?? 03 7d a8 81 ef 39 19 00 00 2b f8 6a 00 e8 ?? ?? ?? ?? 03 f8 31 3e 83 c3 04 83 c6 04 3b 5d cc 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PGGG_2147959405_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGGG!MTB"
        threat_id = "2147959405"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 c0 01 1e ba 8a a5 08 00 8b 7d c8 03 fa 03 fb 03 f8 c7 45 a8 39 19 00 00 6a 00 e8 ?? ?? ?? ?? 03 7d a8 81 ef 39 19 00 00 2b f8 6a 00 e8 [0-15] f8 31 3e 83 c3 04 83 c6 04 3b 5d cc 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_KK_2147959408_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.KK!MTB"
        threat_id = "2147959408"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {33 c0 01 1e ba 8a a5 08 00 8b 7d c8 03 fa 03 fb 03 f8 c7 45 ?? ?? ?? 00 00 6a 00 e8 ?? ?? ?? ?? 03 7d a8 81 ef [0-23] f8 31 3e 83 c3 04 83 c6 04 3b 5d cc 72}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_WWF_2147959462_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.WWF!MTB"
        threat_id = "2147959462"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {2b f8 31 3e 83 c3 04 83 c6 04 3b 5d cc 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_MON_2147959463_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.MON!MTB"
        threat_id = "2147959463"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {33 c0 01 1e ba 8a a5 08 00 03 55 c8 03 d3 03 c2 ba 39 19 00 00 03 d0 81 ea 39 19 00 00 31 16 83 c3 04 83 c6 04 3b 5d cc 72 d6}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_ZZN_2147959563_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.ZZN!MTB"
        threat_id = "2147959563"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {2b d0 52 6a 00 e8 ?? 9e fa ff 5a 2b d0 52 6a 00 e8 ?? 9e fa ff 5a 2b d0 31 16 83 c3 04 83 c6 04 3b 5d cc 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PGGH_2147959707_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGGH!MTB"
        threat_id = "2147959707"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {33 c0 01 1e ba 8a a5 08 00 03 55 c8 03 d3 03 d0 b9 39 19 00 00 03 ca 81 e9 39 19 00 00 2b c8 31 0e 83 c3 04 83 c6 04 3b 5d cc 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PGGI_2147960110_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGGI!MTB"
        threat_id = "2147960110"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 ff 01 1e b8 8a a5 08 00 03 45 c8 03 c3 03 c7 89 45 b4 c7 45 a4 2b 16 00 00 6a 00 e8 ?? ?? ?? ?? 8b 55 b4 03 55 a4 81 ea 2b 16 00 00 2b d7 2b d0 31 16 83 c3 04 83 c6 04 3b 5d cc 72 c2}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PGGJ_2147960406_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGGJ!MTB"
        threat_id = "2147960406"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 ff 01 1e b8 8a a5 08 00 03 45 c8 03 c3 03 c7 89 45 b4 c7 45 a4 2b 16 00 00 6a 00 e8 ?? ?? ?? ?? 8b 55 b4 03 55 a4 81 ea 2b 16 00 00 2b d7 2b d0 52 6a 00 e8 ?? ?? ?? ?? 5a 2b d0 52 6a 00 e8 ?? ?? ?? ?? 5a 2b d0 31 16 83 c3 04 83 c6 04 3b 5d cc 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PGGK_2147960496_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGGK!MTB"
        threat_id = "2147960496"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8a a5 08 00 03 45 c8 03 c3 03 c7 89 45 b4 c7 45 a4 2b 16 00 00 6a 00 e8 ?? ?? ?? ?? 8b 55 b4 03 55 a4 81 ea 2b 16 00 00 2b d7 2b d0 52 6a 00 e8 [0-31] e8 ?? ?? ?? ?? 5a 2b d0 31 16 83 c3 04 83 c6 04 3b 5d cc 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_GGCL_2147960950_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.GGCL!MTB"
        threat_id = "2147960950"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8a a5 08 00 ?? ?? ?? 03 ?? 03 [0-31] 00 00 [0-15] 81 ?? ?? ?? 00 00 2b [0-47] 31 ?? 83 c3 04 83 c6 04 3b 5d ?? 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_VVS_2147961060_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.VVS!MTB"
        threat_id = "2147961060"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {2b d0 52 6a 00 e8 ?? ?? ?? ?? 5a 2b d0 52 6a 00 e8 ?? ?? ?? ?? 5a 2b d0 31 13 83 c6 04 83 c3 04 3b 75 d4 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_ZZS_2147961304_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.ZZS!MTB"
        threat_id = "2147961304"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {03 d6 03 d0 b9 b2 84 31 00 03 ca 81 e9 b2 84 31 00 2b c8 31 0b 83 c6 04 83 c3 04 3b 75 d4 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_NNS_2147961415_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.NNS!MTB"
        threat_id = "2147961415"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {03 45 d0 03 c6 03 c7 89 45 bc c7 45 ac b2 84 31 00 6a 00 e8 ?? ?? ?? ?? 8b 55 bc 03 55 ac 81 ea b2 84 31 00 2b d7 03 c2 31 03 83 c6 04 83 c3 04 3b 75 d4 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_RAM_2147961543_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.RAM!MTB"
        threat_id = "2147961543"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8b 55 bc 03 55 ac 81 ea b2 84 31 00 2b d7 03 c2 50 6a 00 e8 67 ed fa ff 5a 2b d0 31 13 83 c6 04 83 c3 04 3b 75 d4 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_RAL_2147961681_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.RAL!MTB"
        threat_id = "2147961681"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {03 d0 52 6a 00 e8 02 4b fa ff 5a 2b d0 52 6a 00 e8 f7 4a fa ff 5a 03 d0 31 13 83 c6 04 83 c3 04 3b 75 d4 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_VNS_2147961809_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.VNS!MTB"
        threat_id = "2147961809"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b 12 03 15 ?? ?? ?? ?? 03 c2 8b 15 ?? ?? ?? ?? 89 02 6a 00 e8 22 2a f8 ff 8b 15 ?? ?? ?? ?? 03 15 ?? ?? ?? ?? 03 15 ?? ?? ?? ?? 03 c2 8b 15 ?? ?? ?? ?? 31 02 83 05 ?? ?? ?? ?? 04 6a 00 e8 f8 29 f8 ff 83 c0 04 01 05 ?? ?? ?? ?? a1 ?? ?? ?? ?? 3b 05 ?? ?? ?? ?? 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_WBM_2147961810_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.WBM!MTB"
        threat_id = "2147961810"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {6a 00 e8 5c 8a fa ff 6a 00 e8 55 8a fa ff 6a 00 e8 4e 8a fa ff 6a 00 e8 47 8a fa ff 6a 00 e8 40 8a fa ff 6a 00 e8 39 8a fa ff 8b 45 b8 03 45 a8 2d 0d e0 00 00 2b c7 03 45 9c 31 03 83 c6 04 83 c3 04 3b 75 d0 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_RRM_2147961907_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.RRM!MTB"
        threat_id = "2147961907"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8b 55 b8 03 55 a8 81 ea 0d e0 00 00 2b d7 03 55 9c 2b d0 31 13 83 c6 04 83 c3 04 3b 75 d0 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_QWE_2147962130_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.QWE!MTB"
        threat_id = "2147962130"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b 55 b8 03 55 a8 81 ea 0d e0 00 00 2b d7 03 55 9c 2b d0 52 6a 00 e8 ?? ?? ?? ?? 5a 03 d0 31 13 83 c6 04 83 c3 04 3b 75 d0 0f 82}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_ZXC_2147962262_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.ZXC!MTB"
        threat_id = "2147962262"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {03 d0 03 55 9c 52 6a 00 e8 ?? ?? ?? ?? 5a 2b d0 52 6a 00 e8 ?? ?? ?? ?? 5a 03 d0 31 13 83 c6 04 83 c3 04 3b 75 d0 0f 82}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PGCG_2147962439_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGCG!MTB"
        threat_id = "2147962439"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {2b d0 01 d7 eb [0-15] 33 [0-31] 33 [0-15] 8a a5 08 00 03 [0-10] 03 [0-10] 03 [0-175] 03 [0-31] 2b [0-95] 31 ?? 83 c6 04 83 c3 04 3b 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_AXF_2147962630_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.AXF!MTB"
        threat_id = "2147962630"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {2b d7 03 55 98 03 55 94 81 ea 2b fd 07 00 2b d0 52 6a 00 e8 ?? ?? ?? ?? 5a 2b d0 31 13 83 c6 04 83 c3 04 3b 75 cc 0f 82}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_ISL_2147962901_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.ISL!MTB"
        threat_id = "2147962901"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {03 fa 03 fe 03 f8 6a 00 e8 2e c1 f8 ff 50 8b c7 5a 2b c2 31 03 83 c6 04 83 c3 04 3b 75 cc 72 d4}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PGGD_2147963061_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGGD!MTB"
        threat_id = "2147963061"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {2b d0 01 d7 eb [0-15] 33 [0-31] 33 [0-15] 8a a5 08 00 [0-15] 03 [0-10] 03 [0-10] 03 [0-175] 2b [0-95] 31 ?? 83 c6 04 83 c3 04 3b 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_DSL_2147963081_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.DSL!MTB"
        threat_id = "2147963081"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {2b f8 6a 00 e8 ?? ?? ?? ?? 03 f8 6a 00 e8 ?? ?? ?? ?? 03 7d a4 81 ef 5c 11 00 00 2b f8 31 3b 83 c6 04 83 c3 04 3b 75 d0 0f 82}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PGGS_2147963230_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGGS!MTB"
        threat_id = "2147963230"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8a a5 08 00 [0-15] 03 [0-10] 03 [0-10] 03 [0-175] 2b [0-95] 31 ?? 83 c6 04 83 c3 04 3b 75}  //weight: 5, accuracy: Low
        $x_5_2 = {8a a5 08 00 [0-15] 03 [0-10] 03 [0-10] 03 [0-175] 2b [0-95] 31 ?? 83 c3 04 83 c6 04 3b 5d}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win32_GCleaner_PGGS_2147963230_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGGS!MTB"
        threat_id = "2147963230"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {2b d0 01 d7 eb [0-31] 33 [0-15] 8a a5 08 00 [0-15] 03 [0-10] 03 [0-10] 03 [0-175] 2b [0-95] 31 ?? 83 c6 04 83 c3 04 3b 75}  //weight: 5, accuracy: Low
        $x_5_2 = {2b d0 01 d7 eb [0-31] 33 [0-15] 8a a5 08 00 [0-15] 03 [0-10] 03 [0-10] 03 [0-175] 2b [0-95] 31 ?? 83 c3 04 83 c6 04 3b 5d}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win32_GCleaner_ISS_2147963350_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.ISS!MTB"
        threat_id = "2147963350"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {03 f8 6a 00 e8 ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 03 7d a4 81 ef 5c 11 00 00 2b f8 31 3e 83 c3 04 83 c6 04 3b 5d d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_SOF_2147963496_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.SOF!MTB"
        threat_id = "2147963496"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {03 fa 03 fb 03 f8 6a 00 e8 ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 03 7d a4 81 ef 5c 11 00 00 2b f8 31 3e 83 c3 04 83 c6 04 3b 5d d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_LKV_2147963668_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.LKV!MTB"
        threat_id = "2147963668"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 03 7d a4 81 ef 7c 0d 00 00 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 31 3e 83 c3 04 83 c6 04 3b 5d d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PGGA_2147963724_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGGA!MTB"
        threat_id = "2147963724"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 c0 01 1e ba 8a a5 08 00 8b 7d cc 03 fa 03 fb 03 f8 6a 00 e8 ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 03 7d a4 81 ef 7c 0d 00 00 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 31 3e 83 c3 04 83 c6 04 3b 5d d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_VDV_2147963770_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.VDV!MTB"
        threat_id = "2147963770"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {2b f8 6a 00 e8 ?? ?? ?? ?? 03 7d a4 81 ef ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 31 3e 83 c3 04 83 c6 04 3b 5d d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PGGB_2147963899_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGGB!MTB"
        threat_id = "2147963899"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {2b f8 6a 00 e8 ?? ?? ?? ?? 03 7d a4 81 ef 00 11 00 00 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 31 3e 83 c3 04 83 c6 04 3b 5d d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_MMV_2147964033_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.MMV!MTB"
        threat_id = "2147964033"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {2b f8 6a 00 e8 ?? ?? ?? ?? 97 2b c7 03 45 a4 2d c8 18 00 00 31 06 83 c3 04 83 c6 04 3b 5d d0 0f 82}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_SJ_2147964101_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.SJ!MTB"
        threat_id = "2147964101"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {43 6f 6d 4f 62 6a 43 72 65 61 74 65 28 22 57 69 6e 48 74 74 70 2e 57 69 6e 48 74 74 70 52 65 71 75 65 73 74 2e 35 2e 31 22 29 0a 77 68 72 2e 4f 70 65 6e 28 22 47 45 54 22 2c 20 22 68 74 74 70 3a 2f 2f 31 37 38 2e 31 36 2e 35 32 2e 36 35 2f 73 75 63 63 65 73 73}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_MYV_2147964342_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.MYV!MTB"
        threat_id = "2147964342"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 31 3e 83 c3 04 83 c6 04 3b 5d d0 0f 82}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_TPV_2147964686_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.TPV!MTB"
        threat_id = "2147964686"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 03 7d a4 81 ef 31 d4 00 00 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 31 3e 83 c3 04 83 c6 04 3b 5d d0 0f 82}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_KKA_2147964885_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.KKA!MTB"
        threat_id = "2147964885"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {2b f8 6a 00 e8 ?? ?? ?? ?? 03 7d a4 81 ef ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 31 3e 83 c3 04 83 c6 04 3b 5d d0}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PGGM_2147965369_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGGM!MTB"
        threat_id = "2147965369"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {03 7d a4 81 ef 01 15 00 00 2b f8 6a 00 e8 ?? ?? ?? ?? 03 f8 6a 00 e8 ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 31 3e 6a 00 e8 ?? ?? ?? ?? bf 04 00 00 00 2b f8 6a 00 e8 ?? ?? ?? ?? 03 f8 03 df}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_KLZ_2147965379_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.KLZ!MTB"
        threat_id = "2147965379"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {2b f8 6a 00 e8 ?? ?? ?? ?? 03 f8 03 df 6a 00 e8 ?? ?? ?? ?? bf 04 00 00 00 2b f8 6a 00 e8 ?? ?? ?? ?? 03 f8 01 fe 3b 5d d0 0f 82}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PGGN_2147965651_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGGN!MTB"
        threat_id = "2147965651"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {03 7d a4 81 ef 23 6e 0a 00 2b f8 6a 00 e8 ?? ?? ?? ?? 2b f8 31 3e 83 c3 04 83 c6 04 3b 5d d0 0f 82}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_IVZ_2147968450_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.IVZ!MTB"
        threat_id = "2147968450"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 c0 01 1e ba 8a a5 08 00 8b 7d c8 03 fa 03 fb 03 f8 6a 00 e8 ?? ?? ?? ?? 03 f8 31 3e 83 c3 04 83 c6 04 3b 5d cc 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PGCE_2147973701_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGCE!MTB"
        threat_id = "2147973701"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b 13 89 13 01 33 8b 7d cc 81 c7 8a a5 08 00 03 fe 03 f8 81 ef 12 16 05 00 6a 00 e8 ?? ?? ?? ?? 6a 00 e8 ?? ?? ?? ?? 31 3b 83 c6 04 83 c3 04 3b 75 d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PGCD_2147973705_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PGCD!MTB"
        threat_id = "2147973705"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b 13 89 13 01 33 8b 7d cc 81 c7 8a a5 08 00 03 fe 03 f8 81 ef ?? ?? ?? ?? 6a 00 e8 ?? ?? ?? ?? 6a 00 e8 ?? ?? ?? ?? 6a 00 e8 ?? ?? ?? ?? 6a 00 e8 ?? ?? ?? ?? 31 3b 83 c6 04 83 c3 04 3b 75 d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PG_2147979439_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PG!MTB"
        threat_id = "2147979439"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {b8 12 16 05 00 8b 0b 89 0b 01 33 8b 4d cc 81 c1 8a a5 08 00 03 ce 03 c1 2d 12 16 05 00 31 03 83 c6 04 83 c3 04 3b 75 d0 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PG_2147979439_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PG!MTB"
        threat_id = "2147979439"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {b8 12 16 05 00 8b 16 89 16 01 1e 8b 7d cc 81 c7 8a a5 08 00 03 fb 03 f8 81 ef 12 16 05 00 6a 00 e8 ?? ?? ?? ?? 6a 00 e8 ?? ?? ?? ?? 6a 00 e8 ?? ?? ?? ?? 6a 00 e8 ?? ?? ?? ?? 31 3e 83 c3 04 83 c6 04 3b 5d d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PC_2147979752_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PC!MTB"
        threat_id = "2147979752"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {b8 12 16 05 00 8b 16 89 16 01 1e 8b 7d cc 81 c7 8a a5 08 00 03 fb 03 f8 81 ef 12 16 05 00 6a 00 e8 ?? ?? ?? ?? 6a 00 e8 [0-42] 31 3e 83 c3 04 83 c6 04 3b 5d d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PD_2147980017_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PD!MTB"
        threat_id = "2147980017"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {b8 12 16 05 00 8b 16 89 16 01 1e 8b 7d cc 81 c7 8a a5 08 00 03 fb 03 f8 81 ef 12 16 05 00 6a 00 e8 [0-63] 6a 00 e8 ?? ?? ?? ?? 31 3e 83 c3 04 83 c6 04 3b 5d d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PE_2147980150_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PE!MTB"
        threat_id = "2147980150"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {bf 12 16 05 00 [0-31] 5a 2b d0 89 16 01 1e 8b 45 cc 05 8a a5 08 00 03 c3 03 f8 81 ef 12 16 05 00 6a 00 e8 [0-15] 6a 00 e8 ?? ?? ?? ?? 31 3e 83 c3 04 83 c6 04 3b 5d d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PF_2147980304_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PF!MTB"
        threat_id = "2147980304"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {b8 12 16 05 00 8b 16 89 16 01 1e 8b 7d cc 81 c7 8a a5 08 00 03 fb 03 f8 81 ef 12 16 05 00 6a 00 e8 [0-47] 2b f8 31 3e 83 c3 04 83 c6 04 3b 5d d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PL_2147981344_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PL!MTB"
        threat_id = "2147981344"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {b8 12 16 05 00 8b 13 89 13 01 33 8b 7d cc 81 c7 8a a5 08 00 03 fe 03 f8 81 ef 12 16 05 00 6a 00 e8 ?? ?? ?? ?? 03 f8 31 3b 83 c6 04 83 c3 04 3b 75 d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PL_2147981344_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PL!MTB"
        threat_id = "2147981344"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {b8 12 16 05 00 8b 13 89 13 01 33 8b 7d cc 81 c7 8a a5 08 00 03 fe 03 f8 81 ef 12 16 05 00 6a 00 e8 [0-63] 03 f8 31 3b 83 c6 04 83 c3 04 3b 75 d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PM_2147981905_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PM!MTB"
        threat_id = "2147981905"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {b8 12 16 05 00 8b 13 89 13 01 33 8b 7d cc 81 c7 8a a5 08 00 03 fe 03 f8 81 ef 12 16 05 00 6a 00 e8 [0-175] 03 f8 31 3b 83 c6 04 83 c3 04 3b 75 d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PN_2147982436_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PN!MTB"
        threat_id = "2147982436"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {bf 12 16 05 00 6a 00 e8 [0-15] 8b 13 03 d6 03 c2 89 03 6a 00 e8 ?? ?? ?? ?? 8b 55 cc 81 c2 8a a5 08 00 03 d6 03 fa 81 ef 12 16 05 00 03 c7 8b f8 6a 00 e8 [0-31] 03 f8 31 3b 83 c6 04 83 c3 04 3b 75 d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PO_2147982778_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PO!MTB"
        threat_id = "2147982778"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {bf 12 16 05 00 6a 00 e8 [0-15] 8b 13 03 d6 03 c2 89 03 6a 00 e8 ?? ?? ?? ?? 8b 55 cc 81 c2 8a a5 08 00 03 d6 03 fa 81 ef 12 16 05 00 03 c7 8b f8 6a 00 e8 56 e1 f7 ff 6a 00 [0-63] 03 f8 31 3b 83 c6 04 83 c3 04 3b 75 d0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PP_2147983662_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PP!MTB"
        threat_id = "2147983662"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {bf 12 16 05 00 6a 00 e8 ?? ?? ?? ?? 01 03 6a 00 e8 ?? ?? ?? ?? 8b 13 03 d6 03 c2 89 03 6a 00 e8 ?? ?? ?? ?? 8b 55 cc 81 c2 8a a5 08 00 03 d6 03 fa 81 ef 12 16 05 00 03 c7 8b f8 6a 00 e8 [0-79] 03 f8 31 3b 83 c6 04 83 c3 04 3b 75 d0}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_GCleaner_PP_2147983662_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/GCleaner.PP!MTB"
        threat_id = "2147983662"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "GCleaner"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {bf 12 16 05 00 6a 00 e8 ?? ?? ?? ?? 01 03 6a 00 e8 ?? ?? ?? ?? 8b 13 03 d6 03 c2 89 03 6a 00 e8 ?? ?? ?? ?? 8b 55 cc 81 c2 8a a5 08 00 03 d6 03 fa 81 ef 12 16 05 00 03 c7 8b f8 6a 00 e8 [0-47] 03 f8 31 3b 83 c6 04 83 c3 04 3b 75 d0 72 86}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

