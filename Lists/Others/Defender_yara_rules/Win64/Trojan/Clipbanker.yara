rule Trojan_Win64_Clipbanker_MA_2147839262_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Clipbanker.MA!MTB"
        threat_id = "2147839262"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Clipbanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 89 ee 48 81 c6 3f 01 00 00 48 8b 36 48 81 c6 09 00 00 00 4c 0f b7 2e 48 89 e8 48 05 2f 00 00 00 44 03 28 49 89 ef 49 81 c7 6f 01 00 00 45 03 2f 49 89 ef 49 81 c7 2f 00 00 00 45 21 2f 48 89 ea 48 81 c2 dd 00 00 00 48 89 eb 48 81 c3 2c 00 00 00 40 8a 3b}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Clipbanker_CCHT_2147903450_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Clipbanker.CCHT!MTB"
        threat_id = "2147903450"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Clipbanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {33 c9 ff 15 ?? ?? ?? ?? 85 c0 0f 84 ?? ?? ?? ?? b9 01 00 00 00 ff 15 ?? ?? ?? ?? 48 8b f8 48 8b c8 ff 15 ?? ?? ?? ?? 48 8b d8 48 c7 c6 ff ff ff ff 4c 8b c6 49 ff c0 42 80 3c 00 00 75}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Clipbanker_AHC_2147948331_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Clipbanker.AHC!MTB"
        threat_id = "2147948331"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Clipbanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 8b 85 90 01 00 00 48 63 48 04 8b c7 48 83 bc 0d d8 01 00 00 00 41 0f 45 c7 0b 84 0d a0 01 00 00 83 e0 15 83 c8 02 89 84 0d a0 01 00 00 23 84 0d a4 01 00 00 0f 85}  //weight: 5, accuracy: High
        $x_3_2 = {8b 45 d0 ff c0 89 44 24 28 48 89 4c 24 20 41 b9 01 00 00 00 45 33 c0 48 8d 15 ?? ?? ?? ?? 48 8b 4c 24 50 ff 15}  //weight: 3, accuracy: Low
        $x_2_3 = "cosmos1depk54cuajgkzea6zpgkq36tnjwdzv4afc3d27" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Clipbanker_ARR_2147962420_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Clipbanker.ARR!MTB"
        threat_id = "2147962420"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Clipbanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {47 8a 0c 07 41 30 d1 44 88 0c 01 48 ff c0 49 ff c0 80 c2 ?? 4c 39 c7 75}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Clipbanker_ARR_2147962420_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Clipbanker.ARR!MTB"
        threat_id = "2147962420"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Clipbanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_9_1 = {0f b6 0c 10 80 f1 ?? 88 0c 18 48 ff c0 48 3d}  //weight: 9, accuracy: Low
        $x_11_2 = {f3 0f 6f 04 10 0f 57 c1 f3 0f 7f 04 18 f3 0f 6f 44 10 ?? 0f 57 c1 f3 0f 7f 44 18 ?? f3 0f 6f 44 10 ?? 0f 57 c1 f3}  //weight: 11, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Clipbanker_ARR_2147962420_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Clipbanker.ARR!MTB"
        threat_id = "2147962420"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Clipbanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "CleanSystem_17582" wide //weight: 10
        $x_6_2 = "TBm5VQsN49N7pUaqjvova8jowYFti5NwzL" ascii //weight: 6
        $x_4_3 = "1AtEoX9gmTZCw2YRP5JRgTSagdLPYcDrQC" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Clipbanker_AHA_2147968042_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Clipbanker.AHA!MTB"
        threat_id = "2147968042"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Clipbanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "payload\\src\\persist.rs" ascii //weight: 30
        $x_20_2 = "payload\\src\\scanner.rs" ascii //weight: 20
        $x_10_3 = {48 89 d8 48 c1 e0 04 4c 89 2c 06 48 89 7c 06 08 48 ff c3 48 89 9d d0 00 00 00 4c 89 f2}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Clipbanker_PGCl_2147971739_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Clipbanker.PGCl!MTB"
        threat_id = "2147971739"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Clipbanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 89 d8 83 e0 1f 0f b6 04 02 30 04 1e 48 83 c3 01 48 81 fb ?? ?? ?? ?? 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Clipbanker_LRI_2147972614_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Clipbanker.LRI!MTB"
        threat_id = "2147972614"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Clipbanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b c2 ff c2 48 8d 0c 18 83 e0 3f 0f b6 84 04 d0 00 00 00 30 01 44 8b 9c 24 88 00 00 00 41 3b d3}  //weight: 20, accuracy: High
        $x_10_2 = {48 63 d1 41 0f b6 ca 41 0f b6 fa 0f af f9 41 0f b6 ca 44 8d 50 0d 40 32 7c 14 60 6b d1 6d 41 8d 49 0b 80 c2 2f 40 32 fa 42 88 bc 04 dc 00 00 00 81 e1 1f 00 00 80}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Clipbanker_PC_2147977718_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Clipbanker.PC!MTB"
        threat_id = "2147977718"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Clipbanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {45 32 c3 46 32 04 10 45 32 c8 41 80 f1 ?? 41 c0 c9 05 49 6b c6 07 0f b6 c8 49 8b c6 25 ff 03 00 00 44 32 0c 11 33 d2 44 32 0c 38 49 8d 46 02 49 f7 f7 48 8b 45 40 44 02 0c 16 45 02 cb 45 30 0c 06 4c 8b f3 48 3b 5d 48 0f 82}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Clipbanker_LR_2147985128_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Clipbanker.LR!MTB"
        threat_id = "2147985128"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Clipbanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 b8 95 0a 22 27 b7 c1 7c 51 48 8b ca 48 0f af c8 48 8b c1 49 33 c0 48 c1 e8 1d 48 33 c8 49 33 c8 48 b8 cd 8c 55 ed d7 af 51 ff 48 0f af c8 48 8b c1 48 c1 e8 20 32 c1 0f b6 c8 66 33 4c 54 48 48 8d 45 88}  //weight: 10, accuracy: High
        $x_20_2 = {b8 98 3a 00 00 89 85 d8 00 00 00 89 85 dc 00 00 00 b8 30 75 00 00 89 85 e0 00 00 00 89 85 e4 00 00 00 45 8b cd 4c 8d 85 d8 00 00 00 33 d2 49 8b ce}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Clipbanker_LA_2147985129_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Clipbanker.LA!MTB"
        threat_id = "2147985129"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Clipbanker"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {48 8b ca 49 0f af cd 48 8b c1 49 33 c0 48 c1 e8 1d 48 33 c8 49 33 c8 49 0f af c9 48 8b c1 48 c1 e8 20 32 c1 0f b6 c8 66 33 4c 54 20 48 8d 44 24 38 4c 39 7d 97 48 0f 47 44 24 38 66 89 0c 50 49 03 d4 48 3b d7}  //weight: 30, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

