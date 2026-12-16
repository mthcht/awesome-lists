rule Trojan_MSIL_Xworm_NEAA_2147844429_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.NEAA!MTB"
        threat_id = "2147844429"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "$82ff5e55-94f0-4530-b928-7deaba1cdf37" ascii //weight: 5
        $x_1_2 = "get_HardwareLock_BIOS" ascii //weight: 1
        $x_1_3 = "GetProcessesByName" ascii //weight: 1
        $x_1_4 = "IntelliLock.Licensing" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_NEAB_2147844543_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.NEAB!MTB"
        threat_id = "2147844543"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {02 11 01 28 0d 00 00 06 13 03 38 18 00 00 00 28 ?? 00 00 0a 11 00 28 13 00 00 06 28 ?? 00 00 0a 13 01}  //weight: 10, accuracy: Low
        $x_1_2 = "DebuggerHiddenAttribute" ascii //weight: 1
        $x_1_3 = "secondopen" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_KAD_2147905524_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.KAD!MTB"
        threat_id = "2147905524"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "nc.bmexcellentfocus" ascii //weight: 2
        $x_2_2 = "SecurityHealth.bin" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_KAE_2147910953_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.KAE!MTB"
        threat_id = "2147910953"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {5f 63 13 04 08 11 04 60 d2 0c 07 11 05 25 20 01 00 00 00 58 13 05 08 9c}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_KAG_2147917156_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.KAG!MTB"
        threat_id = "2147917156"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {9a 0d 00 07 08 8f ?? 00 00 01 25 71 ?? 00 00 01 09 08 09 8e 69 5d 91 61 d2 81 ?? 00 00 01 00 11 07 17 58 13 07}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_SWJ_2147925453_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.SWJ!MTB"
        threat_id = "2147925453"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {00 20 00 40 00 00 6a 06 6f ?? 00 00 0a 06 6f ?? 00 00 0a 59 28 ?? 00 00 0a 69 13 06 06 11 04 16 11 06 6f ?? 00 00 0a 13 07 16 13 08 38 29 00 00 00 00 11 04 11 08 11 04 11 08 91 7e 11 00 00 04 11 05 91 61 08 11 05 91 61 d2 9c 11 05 17 58 09 5d 13 05 00 11 08 17 58 13 08 11 08 11 07 fe 04 13 09 11 09 3a c8 ff ff ff 07 11 04 16 11 07 6f ?? 00 00 0a 00 00 06 6f ?? 00 00 0a 06 6f ?? 00 00 0a fe 04 13 0a 11 0a 3a 73 ff ff ff}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_YAC_2147933902_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.YAC!MTB"
        threat_id = "2147933902"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {09 59 08 1f 0a 5d 59 20 00 01 00 00 58 20 00 01 00 00 5d d1 13 04 07}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_SWB_2147937546_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.SWB!MTB"
        threat_id = "2147937546"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {d0 49 00 00 01 28 ?? 00 00 0a 72 da 01 00 70 18 8d 1f 00 00 01 25 16 d0 17 00 00 01 28 ?? 00 00 0a a2 25 17 d0 1f 00 00 01 28 ?? 00 00 0a a2 28 ?? 00 00 0a 14 18 8d 07 00 00 01 25 16 02 8c 17 00 00 01 a2 25 17 03 a2 6f ?? 00 00 0a 74 42 00 00 01 2a}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_SWC_2147937547_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.SWC!MTB"
        threat_id = "2147937547"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {1f 10 8d 0e 00 00 01 13 07 09 28 ?? 00 00 0a 16 11 07 16 1a 28 ?? 00 00 0a 11 04 28 ?? 00 00 0a 16 11 07 1a 1a 28 ?? 00 00 0a 11 05 28 ?? 00 00 0a 16 11 07 1e 1a 28 ?? 00 00 0a 11 06 28 ?? 00 00 0a 16 11 07 1f 0c 1a 28 ?? 00 00 0a 11 07 2a}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_SWD_2147939096_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.SWD!MTB"
        threat_id = "2147939096"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0c 08 6f 07 00 00 0a 0d 09 14 28 ?? 00 00 0a 2c 44 72 d4 aa 01 70 09 6f ?? 00 00 0a 28 ?? 00 00 0a 28 ?? 00 00 0a 09 6f ?? 00 00 0a 8e 69 2c 16 17 8d 01 00 00 01 13 07 11 07 16 16 8d 05 00 00 01 a2 11 07 2b 01 14 13 04 09 14 11 04 6f ?? 00 00 0a 26 2b 13 72 fc aa 01 70 72 5c ab 01 70 16 1f 10 28 ?? 00 00 0a 26 de 23}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_ZSS_2147945144_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.ZSS!MTB"
        threat_id = "2147945144"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {2d 01 2a 72 01 00 00 70 28 ?? 00 00 06 0a 16 0b 2b 1a 06 07 8f ?? 00 00 01 25 71 ?? 00 00 01 1f 5a 61 d2 81 ?? 00 00 01 07 17 58 0b 07 06 8e 69 32 e0}  //weight: 10, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_PGW_2147945223_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.PGW!MTB"
        threat_id = "2147945223"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {5d 16 fe 01 13 05 11 05 2c 0f 02 11 04 02 11 04 91 20 ?? 00 00 00 61 b4 9c 11 04 17 d6 13 04 11 04 09 31 d9}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_PGW_2147945223_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.PGW!MTB"
        threat_id = "2147945223"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {14 fe 06 38 00 00 06 73 ?? 00 00 0a 0a 06 14 73 ?? 00 00 0a 20 10 27 00 00 20 98 3a 00 00 6f ?? 00 00 0a 73 ?? 00 00 0a 20 10 27 00 00 20 98 3a 00 00}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_PGW_2147945223_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.PGW!MTB"
        threat_id = "2147945223"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {11 1f 16 94 13 23 11 1f 17 94 13 24 02 11 23 11 24 6f ?? 00 00 0a 13 25 0e 0b 2c 39 11 1b 18 31 34}  //weight: 5, accuracy: Low
        $x_5_2 = {11 27 06 61 06 61 d2 13 27 11 28 16 61 d2 13 28 11 29 06 61 06 61 d2 13 29}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_EM_2147953695_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.EM!MTB"
        threat_id = "2147953695"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "DownloadFileAsync" ascii //weight: 1
        $x_1_2 = "D3DSCache" ascii //weight: 1
        $x_1_3 = "hacker666lgbt" ascii //weight: 1
        $x_1_4 = "main.exe" ascii //weight: 1
        $x_1_5 = "fontdrvhost.exe" ascii //weight: 1
        $x_1_6 = "dllhost.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_EM_2147953695_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.EM!MTB"
        threat_id = "2147953695"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {0a 13 0f 11 0f 17 6f ?? 00 00 0a 11 0f 18 6f ?? 00 00 0a 11 0f 11 09 6f ?? 00 00 0a 11 0f 11 04 6f ?? 00 00 0a 11 0f 6f ?? 00 00 0a 13 10 11 10 11 07 16 11 07 8e 69 6f ?? 00 00 0a 13 0e de 0c}  //weight: 4, accuracy: Low
        $x_2_2 = {11 13 11 14 16 11 15 6f ?? 00 00 0a 11 12 11 14 16 11 14 8e 69 6f ?? 00 00 0a 25 13 15 16 30 e0 11 17 11 13 6f ?? 00 00 0a 7d ?? 00 00 04 de 0c}  //weight: 2, accuracy: Low
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_PGXW_2147954424_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.PGXW!MTB"
        threat_id = "2147954424"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {e2 62 5e 78 70 3f 93 25 b0 26 c7 a1 3f 91 0f 04 ae de 9b 69 9e 5b d5 8f 6f cd ca 88 38 8d 85 98 bc f3 e7 48 a5 11 6d f4 4f 72 98 2f 3b b3 e4 d8 bb cf c6 ec ef 0b b9 cc 1e 77 4e 47 d8 e7 fb 4d 1c 42 01 2c f3 55 03 60 f6 12 a3 f9 4d b2 ae ee 89 10 83 0c 19 e7 b8 5f fb 28 4d e5 4a 82 18 7f}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_PX_2147956814_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.PX!MTB"
        threat_id = "2147956814"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {11 04 11 05 6f ?? ?? 00 0a 13 07 07 12 07 28 ?? ?? 00 0a 6f ?? ?? 00 0a 07 6f ?? ?? 00 0a 02 7b 4c 02 00 04 2f 33 07 12 07 28 ?? ?? 00 0a 6f ?? ?? 00 0a 07 6f ?? ?? 00 0a 02 7b 4c 02 00 04 2f 18 07 12 07 28 ?? ?? 00 0a 6f ?? ?? 00 0a 11 05 17 58 13 05 11 04 08 32 83}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_PX_2147956814_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.PX!MTB"
        threat_id = "2147956814"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {04 03 61 1f ?? 59 06 61 45}  //weight: 5, accuracy: Low
        $x_1_2 = "XLogger" ascii //weight: 1
        $x_1_3 = "callk" ascii //weight: 1
        $x_1_4 = "IsUpdate" ascii //weight: 1
        $x_1_5 = "ActivatePong" ascii //weight: 1
        $x_1_6 = "SetWindowsHookEx" ascii //weight: 1
        $x_1_7 = "MapVirtualKey" ascii //weight: 1
        $x_1_8 = "INDATE" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_MK_2147961029_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.MK!MTB"
        threat_id = "2147961029"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "70"
        strings_accuracy = "High"
    strings:
        $x_25_1 = {20 29 41 00 00 20 44 ab 00 00 61 26 20 c4 7a 01 00 20 2e ed 00 00 59 26 20 66 10 00 00 20 e8 d6 00 00 58 26 20 a8 fb 00 00 20 ec 30 01 00 58 26}  //weight: 25, accuracy: High
        $x_20_2 = "C G!I\"M#O$R%U&Y'\\(^)b*e+h,j-n.q/s0u1w2z3|4" ascii //weight: 20
        $x_15_3 = "X4wbtUAEBLkSBMNLf2Ka3A==" ascii //weight: 15
        $x_10_4 = "qD2NalEvLm/YHMg4jQgJd35HeMETa6jEQdZP2aND1mO46sceGwzflWoth0L+7CsuyvjlLjvDw8MiS5EpyuNp5Mr45S47" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_PGXA_2147962964_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.PGXA!MTB"
        threat_id = "2147962964"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {02 8e b7 1f 50 da 17 da 17 d6 8d 02 00 00 01 0c 16 08 8e b7 17 da 13 13 13 09 2b 1c 08 11 09 02 11 09 1f 50 d6 91 11 07 11 09 11 07 8e b7 5d 91 61 9c 11 09 17 d6 13 09 11 09 11 13 31 de}  //weight: 5, accuracy: High
        $x_1_2 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_PGXO_2147965686_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.PGXO!MTB"
        threat_id = "2147965686"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {02 11 14 11 15 6f ?? 00 00 0a 13 16 19 8d ?? 00 00 01 25 16 12 16 28 ?? 00 00 0a 9c 25 17 12 16 28 ?? 00 00 0a 9c 25 18 12 16 28 ?? 00 00 0a 9c 13 17 16 13 19 2b 78}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_GBVL_2147966801_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.GBVL!MTB"
        threat_id = "2147966801"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "XWormClient" ascii //weight: 2
        $x_2_2 = "CopyPixelOperation" ascii //weight: 2
        $x_2_3 = "CreateDecryptor" ascii //weight: 2
        $x_2_4 = "ToBase64String" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_PMR_2147968421_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.PMR!MTB"
        threat_id = "2147968421"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {00 00 0a 08 07 1f 10 6f ?? 00 00 0a 6f ?? 00 00 0a 08 17 6f ?? 00 00 0a 08 18 6f ?? 00 00 0a 73 13 00 00 0a 0d 09 08 6f ?? 00 00 0a 17 73 ?? 00 00 0a 13 04 11 04 02 1f 10 02 8e 69 1f 10 59 6f ?? 00 00 0a}  //weight: 6, accuracy: Low
        $x_1_2 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_PGXB_2147969786_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.PGXB!MTB"
        threat_id = "2147969786"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 16 0b 2b ?? 06 07 7e 01 00 00 04 07 94 07 1f 64 5d 59 [0-5] 61 d2 9c 07 17 58 0b 07 7e 01 00 00 04 8e 69 32}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_PGXC_2147971300_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.PGXC!MTB"
        threat_id = "2147971300"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {16 13 07 2b 24 11 04 11 07 8f ?? 00 00 01 25 71 ?? 00 00 01 06 11 07 06 8e 69 5d 91 61 d2 81 ?? 00 00 01 11 07 17 58 13 07 11 07 11 04 8e 69 fe 04 13 09 11 09 2d ce}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_PGXE_2147971486_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.PGXE!MTB"
        threat_id = "2147971486"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {5d 0b 02 7b ?? 00 00 04 06 07 6f ?? ?? 00 0a 0c 19 8d ?? 00 00 01 25 16 12 02 28 ?? ?? 00 0a 9c 25 17 12 02 28 ?? ?? 00 0a 9c 25 18 12 02 28 ?? ?? 00 0a 9c 0d 2b 00 09 2a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_BGU_2147971958_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.BGU!MTB"
        threat_id = "2147971958"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {17 73 16 00 00 0a 0c 08 02 16 02 8e 69 ?? ?? 00 00 0a 08 ?? ?? 00 00 0a 07 ?? ?? 00 00 0a 0d de 1e 08 2c 06 08 ?? ?? 00 00 0a dc 07 2c 06 07 ?? ?? 00 00 0a dc 06 2c 06 06 ?? ?? 00 00 0a dc}  //weight: 2, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "Invoke" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_PUR_2147973661_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.PUR!MTB"
        threat_id = "2147973661"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {11 0d 13 04 28 ?? 01 00 0a 11 04 6f ?? 01 00 0a 13 05 11 06 11 05 6f ?? 01 00 0a 28 ?? 01 00 0a 74 ?? ?? 00 01 0b 73 ?? ?? 00 0a 0a 16 07 6f ?? 01 00 0a 17 da 13 0b 13 09 2b 1e 06 07 11 09 16 6f ?? 01 00 0a 13 0c 12 0c 28 ?? 01 00 0a 6f ?? 01 00 0a 11 09 17 d6 13 09 11 09 11 0b ?? ?? 06 6f}  //weight: 3, accuracy: Low
        $x_4_2 = "SillyWorm V4" ascii //weight: 4
        $x_3_3 = "<Xwormmm>" ascii //weight: 3
        $x_2_4 = "BotKito.BootkitRunner" ascii //weight: 2
        $x_2_5 = "taskkill /IM cmstp.exe /F" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_PRY_2147974362_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.PRY!MTB"
        threat_id = "2147974362"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Xworm.SamaDewana" ascii //weight: 2
        $x_3_2 = "da4e1b21-3a23-4026-af49-52629b0d904b" ascii //weight: 3
        $x_2_3 = "Xworm.My.Resources" ascii //weight: 2
        $x_2_4 = "Xworm.Stealer" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_NET_2147974727_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.NET!MTB"
        threat_id = "2147974727"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = "MENNNNNN.dll" ascii //weight: 3
        $x_3_2 = "$8312fdf4-77ae-44cd-b507-96ab391bd3f2" ascii //weight: 3
        $x_2_3 = {00 03 11 12 1f 0c 58 28 ?? 00 00 0a 13 24 03 11 12 1f 10 58 28 ?? 00 00 0a 13 25 03 11 12 1f 14 58 28 ?? 00 00 0a 13 26 11 25 16 fe 02 13 27 11 27}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_WEQ_2147974728_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.WEQ!MTB"
        threat_id = "2147974728"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = "MENNNNN.dll" ascii //weight: 3
        $x_3_2 = "$aac5b1bd-9160-4aa5-ae98-88ca1fa3ea06" ascii //weight: 3
        $x_2_3 = {00 03 11 12 1f 0c 58 28 ?? 00 00 0a 13 24 03 11 12 1f 10 58 28 ?? 00 00 0a 13 25 03 11 12 1f 14 58 28 ?? 00 00 0a 13 26 11 25 16 fe 02 13 27 11 27}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_WRQ_2147975350_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.WRQ!MTB"
        threat_id = "2147975350"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {00 00 0a 13 15 2b 19 11 0e 17 33 0b 12 0f 28 ?? 00 00 0a 13 15 2b 09 12 0f 28 ?? 00 00 0a 13 15 07 11 15 6f ?? 00 00 0a 11 0e}  //weight: 3, accuracy: Low
        $x_3_2 = {02 11 0c 11 0d 6f ?? 00 00 0a 13 0f 11 0c 13 10 11 0d 13 11 11 05 1f 65 6a 5d}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_MRQ_2147975425_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.MRQ!MTB"
        threat_id = "2147975425"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {00 00 00 00 02 00 00 01 57 9d a2 29 09 1f 00 00 00 fa 25 33 00 16 00 00 01 00 00 00 b8 00 00 00 48 00 00 00 31 02 00 00 00 03 00 00 5e 02 00 00 d5 01 00 00 62 00 00 00 6d 05 00 00 01 00 00 00 72 00 00 00 16 00 00 00 1d 01 00 00 31 02 00 00 2b 00 00 00 01 00 00 00 01 00 00 00 06 00 00 00 03 00 00 00 2d 00 00 00 05 00 00 00 12 00 00 00 02 00 00 00}  //weight: 4, accuracy: High
        $x_4_2 = "$DFA6CA63-E522-4259-A8ED-6237A174539E" ascii //weight: 4
        $x_2_3 = {02 11 05 02 11 05 91 20 ?? 00 00 00 61 9c 00 00 00 12 04}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_NT_2147978082_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.NT!MTB"
        threat_id = "2147978082"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {25 47 08 d2 61 d2 52 11 0a 20 ff 00 00 00 5f 2d 0b}  //weight: 1, accuracy: High
        $x_1_2 = {6b 00 6f 00 69 00 00 00 00 00 66 9b b0 55 67 46 ba 4a 81}  //weight: 1, accuracy: High
        $x_1_3 = "5558b73adcfd" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_PU_2147982167_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.PU!MTB"
        threat_id = "2147982167"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {00 00 0a 02 6f 91 00 00 0a 5a 19 5a 03 28 ?? 00 00 0a 0a 02 06 28 ?? 00 00 06 73 93 00 00 0a 0b}  //weight: 6, accuracy: Low
        $x_4_2 = "$47e64b7a-7d7e-4bc9-9a4e-41f61066e875" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_PW_2147983306_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.PW!MTB"
        threat_id = "2147983306"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0c 08 8e 69 28 ?? 00 00 06 0d 16 13 04 2b 1f 08 11 04 8f ?? 00 00 01 25 71 ?? 00 00 01 09 11 04 91 61 d2 81 ?? 00 00 01 11 04 17 58 13 04 11 04 08 8e 69 32 da 08 28 03 00 00 06 2a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Xworm_RU_2147984327_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Xworm.RU!MTB"
        threat_id = "2147984327"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Xworm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "$32b6467a-d742-40d7-9cc4-aa8584b38e84" ascii //weight: 4
        $x_3_2 = "wormieClient.g.resources" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

