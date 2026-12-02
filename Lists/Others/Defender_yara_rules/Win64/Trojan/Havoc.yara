rule Trojan_Win64_Havoc_LKI_2147841083_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.LKI!MTB"
        threat_id = "2147841083"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 10 8b 45 f8 4c 63 c0 48 8b 45 10 4c 01 c0 31 ca 88 10 83 45 fc 01 83 45 f8 01 eb a4}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_AMBB_2147902402_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.AMBB!MTB"
        threat_id = "2147902402"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {45 31 d1 41 31 c1 44 89 c0 45 01 c0 c0 e8 07 45 31 cf 44 8a 4a fe 41 0f af c4 44 88 7a fd 45 31 d1 44 32 52 ff 41 31 c1 89 c8 01 c9 c0 e8 07 45 31 c8 41 0f af c4 44 88 42 fe 45 89 d0 44 31 c0 31 c1 88 4a ff}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_AB_2147903127_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.AB!MTB"
        threat_id = "2147903127"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {2b ca 2b 08 01 0b 48 8b 05 ?? ?? ?? ?? 8b 88 ?? ?? ?? ?? 8b 05 ?? ?? ?? ?? 03 ca 05 ?? ?? ?? ?? 41 8b d0 03 c8 c1 ea 08 89 0d ?? ?? ?? ?? 48 63 4b ?? 48 8b 83 ?? ?? ?? ?? 88 14 01 ff 43 ?? 48 8b 05 ?? ?? ?? ?? 8b 08 31 4b ?? 48 8b 0d ?? ?? ?? ?? 8b 41 28 2d ?? ?? ?? ?? 01 81 ?? ?? ?? ?? 48 8b 05 ?? ?? ?? ?? 48 63 53 ?? 48 8b 88 ?? ?? ?? ?? 44 88 04 0a}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_YAT_2147903376_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.YAT!MTB"
        threat_id = "2147903376"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {33 4f 60 41 33 cb 01 4f ?? 48 8b 05 ?? ?? ?? ?? 8b 08 01 0d ?? ?? ?? ?? 48 63 0d ?? ?? ?? ?? 48 8b 05}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_AA_2147916018_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.AA!MTB"
        threat_id = "2147916018"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {64 65 6d 6f 6e 2e 78 36 34 2e 64 6c 6c 00 44 6c 6c 4d 61 69 6e}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_PAGZ_2147944108_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.PAGZ!MTB"
        threat_id = "2147944108"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {53 48 83 ec 30 80 ?? ?? ?? ?? ?? 00 48 8d 5c 24 28 74 ?? 49 89 d8 ba 01 00 00 00 b9 01 00 00 00 ff 15}  //weight: 3, accuracy: Low
        $x_2_2 = {45 31 c0 48 8d 54 24 68 4c 8d 4c 24 70 c7 44 24 28 04 00 00 00 48 89 c1 c7 44 24 20 00 30 00 00 e8}  //weight: 2, accuracy: High
        $x_2_3 = {41 b9 00 96 01 00 49 89 f0 48 c7 44 24 20 00 00 00 00 48 89 c1 48 89 fa e8}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_PAHA_2147944109_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.PAHA!MTB"
        threat_id = "2147944109"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {53 48 83 ec 40 0f 11 74 24 30 80 3d ?? ?? ?? ?? 00 0f 10 f0 48 8d 5c 24 28 74 1a 49 89 d8 ba 01 00 00 00 b9 01 00 00 00 ff 15}  //weight: 2, accuracy: Low
        $x_1_2 = {45 31 c0 4c 8d 4c 24 40 4c 89 e2 48 89 c1 c7 44 24 28 04 00 00 00 c7 44 24 20 00 30 00 00 ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_PL_2147956597_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.PL!MTB"
        threat_id = "2147956597"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {0f b6 4c 04 60 80 f1 5a 88 4c 05 c0 48 ff c0 48 83 f8 0d 72 eb}  //weight: 4, accuracy: High
        $x_2_2 = {c7 44 24 60 63 6b 74 68 c7 44 24 64 6e 6f 74 68 c7 44 24 68 6f 6f 74 6e c6 44 24 6c 69 c7 44 24 30 09 35 3c 2e c7 44 24 34 2d 3b 28 3f c7 44 24 38 06 17 33 39 c7 44 24 3c 28 35 29 35 c7 44 24 40 3c 2e 06 0d c7 44 24 44 33 34 3e 35 c7 44 24 48 2d 29 06 19 c7 44 24 4c 2f 28 28 3f c7 44 24 50 34 2e 0c 3f c7 44 24 54 28 29 33 35 c7 44 24 58 34 06 08 2f c6 44 24 5c 34 41 8b c7}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_KKQ_2147957348_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.KKQ!MTB"
        threat_id = "2147957348"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {89 d6 c1 fe 1f c1 ee 18 01 f2 0f b6 d2 29 f2 41 89 d3 48 63 d2 0f b6 34 13 41 88 31 88 0c 13 41 02 09 0f b6 c9 0f b6 14 0b 41 30 10 49 83 c0 01 4d 39 c2 75}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_P_2147958374_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.P!MTB"
        threat_id = "2147958374"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "37.72.168.176" wide //weight: 10
        $x_10_2 = "37.72.168.188" wide //weight: 10
        $x_10_3 = "23.227.196.110" wide //weight: 10
        $x_1_4 = "/hz/wishlist/ls/12886" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 1 of ($x_1_*))) or
            ((2 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Havoc_ARR_2147960149_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.ARR!MTB"
        threat_id = "2147960149"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_12_1 = {0f b6 c1 42 32 84 39 ?? ?? ?? ?? ?? ?? 88 44 0d 40 48 ff c1 48 3b ca}  //weight: 12, accuracy: Low
        $x_8_2 = {0f b6 c8 48 8d 55 40 48 03 d0 48 ff c0 32 4c 17}  //weight: 8, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_GTV_2147960706_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.GTV!MTB"
        threat_id = "2147960706"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8b 45 fc 48 63 d0 48 8b 45 10 48 01 d0 0f b6 10 8b 45 fc 48 63 c8 48 8b 45 20 48 01 c8 83 f2 ab 88 10 83 45 fc 01 8b 45 fc 48 98 48 3b 45 18}  //weight: 5, accuracy: High
        $x_5_2 = {29 c2 89 55 fc 8b 45 fc 05 2c 01 00 00 69 c0 e8 03 00 00 89 c1 48 8b 05}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_SX_2147967727_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.SX!MTB"
        threat_id = "2147967727"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {c7 45 1f 4d 69 61 63 41 b8 01 00 00 00 c7 45 23 72 6f 6d 65 48 8d 4d 1f c7 45 27 2e 64 6c 6c}  //weight: 30, accuracy: High
        $x_20_2 = {49 ba 37 6a fb 46 10 cb 8b 85 4d 39 10 4d 8d 40 ?? 8b c1 0f 45 c2 ff c1 8b d0 41 3b c9 72 eb}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_MZZ_2147967832_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.MZZ!MTB"
        threat_id = "2147967832"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 98 ff c2 88 94 03 ?? ?? ?? ?? 31 c0 48 63 d0 ff c0 8a 54 14 20 30 16 48 ff c6 e9}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_KK_2147969209_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.KK!MTB"
        threat_id = "2147969209"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 63 d0 ff c0 8a 54 14 30 30 16 48 ff c6 e9}  //weight: 20, accuracy: High
        $x_10_2 = {45 8a 1c 0a 48 ff c1 45 30 19 49 ff c1 48 83 f9 04}  //weight: 10, accuracy: High
        $x_5_3 = "C:\\Windows\\System32\\notepad.exe" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_KK_2147969209_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.KK!MTB"
        threat_id = "2147969209"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 89 c2 48 8d 3d 52 38 00 00 83 e2 0f 8a 14 17 00 e2 41 89 d0 8a 14 06 29 ca 44 01 c1 44 29 c2 88 14 06 48 ff c0 39 d8}  //weight: 20, accuracy: High
        $x_10_2 = "appdata.bin" ascii //weight: 10
        $x_5_3 = "app\\*_app.exe" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_KK_2147969209_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.KK!MTB"
        threat_id = "2147969209"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "26"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 89 c8 49 f7 e0 48 c1 ea 03 48 89 d0 48 c1 e0 04 48 29 d0 48 89 ca 48 29 c2 41 0f b6 04 12 30 04 0e 48 83 c1 01 49 39 c9}  //weight: 20, accuracy: High
        $x_3_2 = "HermesSec2025CS" ascii //weight: 3
        $x_2_3 = "cs_beacon_holl" ascii //weight: 2
        $x_1_4 = "\\beacon.dat" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_KK_2147969209_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.KK!MTB"
        threat_id = "2147969209"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 8b 4d f8 8b 55 f4 48 89 d0 48 01 c0 48 01 d0 48 c1 e0 03 48 01 c8 48 83 c0 04 8b 00 89 45 e0 8b 45 e0 8b 55 f4 48 8d 0c 95 00 00 00 00 48 8b 55 e8 48 01 ca 0f c8 89 02 83 45 f4 01}  //weight: 20, accuracy: High
        $x_10_2 = {48 8b 45 f8 48 01 d0 0f b6 00 83 f0 ?? 89 c2 48 8d 0d [0-4] 48 8b 45 f8 48 01 c8 88 10 48 83 45 f8 01}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_MK_2147971054_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.MK!MTB"
        threat_id = "2147971054"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 8d 5c 24 2c 48 0f af c2 48 89 d9 48 c1 e8 18 89 44 24 2c 48 8b 06 ff 90 58 01 00 00 48 89 d9 89 44 24 2c 48 8b 06 ff 90 58 01 00 00}  //weight: 20, accuracy: High
        $x_15_2 = {89 c2 48 8b 05 ?? ?? ?? ?? 48 8b 80 20 01 00 00 88 14 30 48 ff c6 48 83 fe 20}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_MK_2147971054_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.MK!MTB"
        threat_id = "2147971054"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {89 d1 31 c0 c1 e9 18 41 b8 04 00 00 00 88 c8 89 d1 c1 e9 10 48 83 ec 30 88 cc 0f b6 ce c1 e2 18 c1 e1 10 0f b7 c0 09 c8 48 8b 4b 08 09 d0 48 8d 54 24 2c}  //weight: 20, accuracy: High
        $x_15_2 = {d1 ea 48 89 d1 48 c1 e1 1e 48 01 d1 48 8d 14 4a 48 c1 ea 3d 69 ca fe ff ff 7f 89 c2 83 e0 01 29 ca 8d 44 02 02}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_MKA_2147975887_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.MKA!MTB"
        threat_id = "2147975887"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b 57 24 48 01 f6 41 8b 84 24 8c 00 00 00 48 01 de 0f b7 0c 16 8b 57 1c 48 8d 0c 8b 8b 14 11 48 01 da 48 89 54 24 28 48 39 fa}  //weight: 20, accuracy: High
        $x_15_2 = {6b c0 21 41 80 f8 60 0f 97 c2 48 ff c1 44 21 da f7 da 83 e2 e0 44 01 c2 0f b6 d2 01 d0}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_KB_2147981006_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.KB!MTB"
        threat_id = "2147981006"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {89 c2 ff c0 8a 54 14 20 30 16 48 ff c6}  //weight: 20, accuracy: High
        $x_10_2 = {44 31 d1 44 31 c9 88 48 fe 89 d1 01 d2 c0 f9 07 83 e1 1b 31 ca 8a 48 ff 44 31 c1 31 ca 88 50 ff 48 8d 54 24 30 48 39 c2}  //weight: 10, accuracy: High
        $x_5_3 = "C:\\Windows\\System32\\notepad.exe" wide //weight: 5
        $x_5_4 = "C:\\Windows\\System32\\mspaint.exe" wide //weight: 5
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*) and 1 of ($x_10_*) and 1 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Havoc_KA_2147981420_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.KA!MTB"
        threat_id = "2147981420"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {45 31 f5 44 0f b6 70 fe 45 31 e6 44 32 60 ff 45 31 f5 44 88 68 fe 41 89 d5 01 d2 41 c0 fd 07 41 83 e5 1b 44 31 ea 44 31 e2 88 50 ff 48 8d 54 24 10 48 39 d0}  //weight: 20, accuracy: High
        $x_10_2 = "C:\\Windows\\System32\\notepad.exe" wide //weight: 10
        $x_5_3 = "/funny_cat.gif" wide //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_A_2147982095_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.A!MTB"
        threat_id = "2147982095"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {45 8d 5a e0 41 80 fa ?? 45 0f b6 d2 45 0f b6 db 45 0f 42 da 45 85 c0 45 0f 44 da 44 6b d0 ?? 41 0f b6 c3 44 01 d0 49 ff c1 eb}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_B_2147982186_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.B!MTB"
        threat_id = "2147982186"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {49 0f af fa 4c 01 cf 48 29 c7 48 89 fb 48 c1 eb ?? 30 1c 31 48 ff c6 4c 39 c6 bb ?? ?? ?? ?? 41 0f 44 db 89 ?? ?? ?? 48 ?? ?? ?? ?? 48 ?? ?? ?? ?? ff 25}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_B_2147982186_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.B!MTB"
        threat_id = "2147982186"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {49 0f af d1 4c 01 d2 49 89 d3 49 c1 eb ?? 44 30 1c 01 48 ff c0 49 39 c0 75}  //weight: 30, accuracy: Low
        $x_20_2 = {0f b6 c9 0f b6 c0 0f 42 c1 44 89 e1 c1 e1 ?? 44 01 e1 44 0f b6 e0 41 01 cc 41 8a 4d 00 49 ff c5 84 c9 75}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_C_2147982187_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.C!MTB"
        threat_id = "2147982187"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8b 0e 48 69 c9 ?? ?? 00 00 48 89 84 0f ?? ?? 00 00 8b 83 ?? ?? 00 00 89 84 0f 14 ?? ?? 00 8b 83 ?? ?? 00 00 8b 0e 48 69 c9 ?? ?? 00 00 89 84 0f ?? ?? 00 00 8b 83 ?? ?? 00 00 8b 0e 48 69 c9 ?? ?? 00 00 89 84 0f ?? ?? 00 00 ff 06}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_D_2147982188_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.D!MTB"
        threat_id = "2147982188"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {40 0f b6 ed 41 89 ec 41 c1 e4 ?? 41 01 ec 4d 89 dd 49 f7 d5 c1 e3 ?? 8d 1c 9b f7 db 41 00 de 41 c0 e7 ?? 45 00 f7 40 c0 e7 ?? 44 00 ff 44 00 e7 40 80 c7 ?? 42 88 3c 19}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_KD_2147982302_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.KD!MTB"
        threat_id = "2147982302"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 31 d0 0f b6 50 fe 44 31 ca 41 31 d0 89 ca 01 c9 c0 fa 07 44 88 40 fe 83 e2 1b 31 ca 0f b6 48 ff 44 31 c9 31 ca 88 50 ff 4c 39 d8}  //weight: 20, accuracy: High
        $x_10_2 = "C:\\Windows\\System32\\notepad.exe" wide //weight: 10
        $x_5_3 = "/funny_cat.gif" wide //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_E_2147983159_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.E!MTB"
        threat_id = "2147983159"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {48 b8 92 8c 4d 22 8c 47 20 34 48 89 44 24 61 48 b8 8c 47 28 e4 2c cb c4 c4 48 89 44 24 69}  //weight: 30, accuracy: High
        $x_20_2 = "main.AmsiProviderr" ascii //weight: 20
        $x_10_3 = "main.junkMath" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_F_2147983160_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.F!MTB"
        threat_id = "2147983160"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {0f 97 c2 48 ff c1 44 21 da f7 da 83 e2 e0 44 01 c2 0f b6 d2 01 d0 eb}  //weight: 30, accuracy: High
        $x_20_2 = {48 01 f6 41 8b 84 24 ?? 00 00 00 48 01 de 0f b7 0c 16 8b 57 ?? 48 8d 0c 8b 8b 14 11 48 01 da}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Havoc_G_2147983161_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Havoc.G!MTB"
        threat_id = "2147983161"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Havoc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {0f 97 c0 42 21 f0 f7 d8 83 e0 e0 01 c8 0f b6 c0 01 f8 eb}  //weight: 30, accuracy: High
        $x_20_2 = {01 db 8b 41 ?? 01 f3 03 5f ?? 0f b7 0b 8d 0c 8e 03 4f ?? 8b 19 01 f3}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

