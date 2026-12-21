rule Trojan_Win64_DonutLoader_TL_2147940639_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.TL!MTB"
        threat_id = "2147940639"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 b9 04 00 00 00 41 b8 00 30 00 00 31 c9 ba 00 00 50 00 ff d0 49 89 c5 48 85 c0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_TL_2147940639_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.TL!MTB"
        threat_id = "2147940639"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 98 0f b6 4c 05 80 8b 85 84 00 00 00 48 63 d0 48 8b 85 a0 00 00 00 48 01 d0 44 89 c2 31 ca 88 10 83 85 84 00 00 00 01}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_BG_2147943164_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.BG!MTB"
        threat_id = "2147943164"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {46 0f b6 0c 0a 45 89 c2 41 83 f2 ff 44 89 ca 44 21 d2 41 83 f1 ff 45 21 c8 44 09 c2 48 8b 00 48 8b 09 88 14 08}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_ETL_2147944203_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.ETL!MTB"
        threat_id = "2147944203"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 63 44 24 20 48 8d 0d 37 11 00 00 0f be 04 01 89 44 24 24 8b 44 24 20 99 83 e0 01 33 c2 2b c2 48 98 48 8b 4c 24 38 0f be 04 01 8b 4c 24 24 33 c8 8b c1 48 63 4c 24 20 48 8b 54 24 30 88 04 0a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_C_2147944570_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.C!MTB"
        threat_id = "2147944570"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {43 8b 14 91 39 c2 7e ?? 41 0f b6 14 00 41 8a 3c 03 48 ff c0 01 ca 48 63 d2 40 88 3c 16 eb}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_PCO_2147945189_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.PCO!MTB"
        threat_id = "2147945189"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {31 00 34 00 31 00 2e 00 39 00 38 00 2e 00 36 00 2e 00 31 00 34 00 3a 00 35 00 35 00 36 00 33 00 2f 00 [0-7] 2e 00 65 00 78 00 65 00}  //weight: 2, accuracy: Low
        $x_2_2 = {31 34 31 2e 39 38 2e 36 2e 31 34 3a 35 35 36 33 2f [0-7] 2e 65 78 65}  //weight: 2, accuracy: Low
        $x_1_3 = "executePowerShell" ascii //weight: 1
        $x_1_4 = "downloadAndRunFile" ascii //weight: 1
        $x_2_5 = "createRandomFolderInAppDataLocal" ascii //weight: 2
        $x_1_6 = "Add-MpPreference -ExclusionPath" ascii //weight: 1
        $x_1_7 = "restartAsAdmin" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_2_*) and 4 of ($x_1_*))) or
            ((3 of ($x_2_*) and 2 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_DonutLoader_GRR_2147945416_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.GRR!MTB"
        threat_id = "2147945416"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 01 c2 0f b6 d2 44 29 c2 41 89 d3 48 63 d2 44 0f b6 04 14 46 88 04 14 88 0c 14 42 02 0c 14 0f b6 c9 0f b6 14 0c 30 13 48 83 c3 01 49 39 d9}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_CD_2147951153_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.CD!MTB"
        threat_id = "2147951153"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8b 4c 24 ?? 0f b6 8c 0c ?? ?? ?? ?? 31 c8 88 c2 48 8b 84 24 ?? ?? ?? ?? 48 8b 8c 24 ?? ?? ?? ?? 48 03 4c 24 ?? 88 14 08 48 8b 44 24}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_PG_2147956156_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.PG!MTB"
        threat_id = "2147956156"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {49 8b c0 83 e0 ?? 0f b6 04 08 42 30 04 06 49 ff c0 4c 3b c7}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_YRS_2147956607_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.YRS!MTB"
        threat_id = "2147956607"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {47 0f b6 1c 10 45 03 cb 41 81 e1 ?? ?? ?? ?? 7d ?? 41 ff c9 41 81 c9 ?? ?? ?? ?? 41 ff c1 49 63 d1 42 0f b6 0c 02}  //weight: 1, accuracy: Low
        $x_1_2 = {43 0f b6 0c 10 48 03 d1 0f b6 ca 42 0f b6 14 01 32 14 2e 88 16 48 ff c6 49 83 ee ?? 75 91}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_ADN_2147957697_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.ADN!MTB"
        threat_id = "2147957697"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {45 33 c9 33 c9 e8 ?? ?? ?? ?? 48 8b 55 68 8b f8 48 83 fa 0f 76 36 48 8b 4d 50 48 ff c2 48 81 fa ?? ?? ?? ?? 72 1b 4c 8b 41 f8 49 2b c8 48 83 e9 08 48 83 f9 1f}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_ADN_2147957697_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.ADN!MTB"
        threat_id = "2147957697"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {4c 89 f0 48 f7 d8 0f 80 ?? 09 00 00 4c 8b ?? ?? 04 00 00 48 8d 0d ?? ?? 01 00 e8 ?? ?? 01 00 48 85 c0 0f 84 ?? 09 00 00 49 89 ?? 48 8d 15 ?? ?? 01 00 48 89 c1}  //weight: 2, accuracy: Low
        $x_1_2 = "silentrift_loader.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_SX_2147957888_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.SX!MTB"
        threat_id = "2147957888"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {72 e4 48 c1 e8 ?? ?? ?? ?? ?? ?? 48 03 c1 b9 ?? ?? ?? ?? 48 33 c1 48 8d 4d}  //weight: 15, accuracy: Low
        $x_10_2 = {48 8b 00 48 83 bd ?? ?? ?? ?? ?? 48 8d 95 ?? ?? ?? ?? 4c 8b c0 48 89 74 24 ?? 48 0f 47 95 ?? ?? ?? ?? 45 33 c9 33 c9}  //weight: 10, accuracy: Low
        $x_5_3 = {0f b6 c8 48 89 4d ?? 8b 4c 24 ?? 48 c1 e8 ?? 89 4c 24 ?? 48 8d 0d ?? ?? ?? ?? 48 89 4c 24 ?? 89 44 24}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_AND_2147957891_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.AND!MTB"
        threat_id = "2147957891"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8b c8 ff 15 ?? ?? ?? ?? 48 8b f0 48 8d 0d ?? db 01 00 ff 15 ?? ?? ?? ?? 48 8d 15 ?? db 01 00 48 8b c8 ff 15 ?? ?? ?? ?? 4c 8b f8 48 8d 0d ?? db 01 00 ff 15 ?? ?? ?? ?? 48 8d 15 ?? db 01 00 48 8b c8 ff 15}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_AND_2147957891_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.AND!MTB"
        threat_id = "2147957891"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {46 0f b6 0c 01 41 80 f1 f0 46 88 0c 00 46 0f b6 4c 01 01 41 80 f1 f0 46 88 4c 00 01 46 0f b6 4c 01 02 41 80 f1 f0 46 88 4c 00 02 46 0f b6 4c 01 03 41 80 f1 f0 46 88 4c 00 03 49 83 c0 04 49 83 f8 0c}  //weight: 2, accuracy: High
        $x_1_2 = {46 0f b6 0c 01 41 80 f1 f0 46 88 0c 00 49 ff c0 48 ff ca}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_GTD_2147958504_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.GTD!MTB"
        threat_id = "2147958504"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {44 0f af c9 41 f6 c1 01 41 0f 94 c1 43 83 3c 20 0a 0f 9c c1 44 08 c9 41 89 c8 41 80 f0 01 45 0f b6 c0 49 c1 e0 05 49 8b 54 10 70 4c 01 f2 66 66 66 2e 0f 1f 84 00 00 00 00 00 31 f6 ff e2}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_PGDO_2147960285_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.PGDO!MTB"
        threat_id = "2147960285"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {61 36 32 39 30 34 39 33 65 63 30 61 65 37 32 66 39 34 62 35 65 34 35 30 37 64 36 33 34 32 30 65 34 30 64 35 65 33 35 34 30 34 64 39 39 61 35 38 33 61 36 32 61 63 66 65 64 64 64 66 64 38 34 38 00 61 33 62 36 34 66 37 63 61 31 65 66 36 35 38 38 36 30 37 65 61 63 34 61 64 64 39 37 66 64 35 64 66 62 62 39 36 33 39 31 37 35 64 34 30 31 32 30 33 38 66 63 35 30 39 38 34 63 30 33 35 62 63 64 00 4e 74 41 6c 6c 6f 63 61 74 65 56 69 72 74 75 61 6c 4d 65 6d 6f 72 79 00 4e 74 50 72 6f 74 65 63 74 56 69 72 74 75 61 6c 4d 65 6d 6f 72 79 00 4e 74 43 72 65 61 74 65 54 68 72 65 61 64 45 78}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_MK_2147961570_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.MK!MTB"
        threat_id = "2147961570"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "110"
        strings_accuracy = "High"
    strings:
        $x_20_1 = "[ Shellcode     : \"%s\"" ascii //weight: 20
        $x_20_2 = "[ Decoy path    : %s" ascii //weight: 20
        $x_20_3 = "[ Target CPU    : %s" ascii //weight: 20
        $x_15_4 = "[ AMSI/WDLP/ETW : %s" ascii //weight: 15
        $x_15_5 = "Donut shellcode" ascii //weight: 15
        $x_10_6 = "Random names + Encryption" ascii //weight: 10
        $x_10_7 = "Only the finest artisanal donuts are made of shells." ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_SJY_2147963211_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.SJY!MTB"
        threat_id = "2147963211"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "svchost.exe" ascii //weight: 1
        $x_1_2 = "Loader" ascii //weight: 1
        $x_1_3 = "http://94.154.35.115/user_profiles_photo/cptchbuild.bin" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_ADL_2147963235_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.ADL!MTB"
        threat_id = "2147963235"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8b c8 ff 15 ?? ?? ?? ?? 48 8b f0 48 8d 0d ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 48 8d 15 ?? ?? ?? ?? 48 8b c8 ff 15 ?? ?? ?? ?? 48 8b e8 48 8d 0d ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 48 8d 15 ?? ?? ?? ?? 48 8b c8 ff 15 ?? ?? ?? ?? 48 8b f8 48 8b 54 24 48 48 2b 54 24 40 33 c9 41 b9 04 00 00 00 41 b8 00 10 00 00 ff d6}  //weight: 2, accuracy: Low
        $x_1_2 = {4c 8b c1 33 d2 b9 e9 fd 00 00 ff 15 ?? ?? ?? ?? 4c 89 74 24 28 44 89 74 24 20 41 b9 04 01 00 00 4c 8d 44 24 ?? 48 8d 94 24 ?? 02 00 00 33 c9 ff 15}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_ADL_2147963235_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.ADL!MTB"
        threat_id = "2147963235"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8d 0d 1b 67 03 00 ff 15 ?? ?? ?? ?? 48 8d 15 1e 67 03 00 48 8b c8 ff 15 ?? ?? ?? ?? 48 8b d8 48 8d 0d fb 66 03 00 ff 15 ?? ?? ?? ?? 48 8d 15 0e 67 03 00 48 8b c8 ff 15 ?? ?? ?? ?? 48 8b f8 48 8d 0d db 66 03 00 ff 15 ?? ?? ?? ?? 48 8d 15 fe 66 03 00 48 8b c8 ff 15 ?? ?? ?? ?? 48 8b f0 48 8b 54 24 48 48 2b 54 24 40 33 c9 41 b9 04 00 00 00 41 b8 00 10 00 00 ff d3 48 8b d8}  //weight: 2, accuracy: Low
        $x_1_2 = "JunkClient/1.0" wide //weight: 1
        $x_1_3 = "JunkWindow" ascii //weight: 1
        $x_1_4 = "ipconfig /flushdns > nul 2>&1" ascii //weight: 1
        $x_1_5 = "chkdsk /f /r > nul 2>&1" ascii //weight: 1
        $x_1_6 = "powershell.exe -Command Get-Process" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_AHA_2147967424_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.AHA!MTB"
        threat_id = "2147967424"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "70"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "storage/v1/object/public/files/newsetupuniversal/dc.bin" ascii //weight: 30
        $x_20_2 = "e[x] Locked:" ascii //weight: 20
        $x_5_3 = "SilverFox" ascii //weight: 5
        $x_5_4 = "meterpreter" ascii //weight: 5
        $x_5_5 = "beacon" ascii //weight: 5
        $x_5_6 = "shellcode" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_AHB_2147972998_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.AHB!MTB"
        threat_id = "2147972998"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 8d 04 92 4c 89 d2 48 29 c2 42 0f b6 44 3a e0 31 d2 41 f7 f7 42 8b 44 bc fc 8b 2c 94 42 89 6c bc fc 89 04 94 49 ff cf 49 ff c8 49 83 ff ?? 77}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_GMF_2147973026_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.GMF!MTB"
        threat_id = "2147973026"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {31 c2 c1 e8 07 31 d0 31 c5 81 f5 ?? ?? ?? ?? 89 6c 24 ?? 31 44 24}  //weight: 5, accuracy: Low
        $x_5_2 = {48 89 02 8b 44 24 ?? 83 e0 01 88 03 8b 44 24 ?? 4c 31 e0 49 89 06 44 8b 7c 24 ?? f6 c1 01}  //weight: 5, accuracy: Low
        $x_1_3 = "VigorOnlineRPC_BootstrapPowerOn" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_GMX_2147973028_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.GMX!MTB"
        threat_id = "2147973028"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 8b 03 49 8b 36 4d 89 f5 49 89 de 4c 89 d3 4d 89 fb 49 89 ff 48 8b bc 24 ?? ?? ?? ?? 4d 89 e2 41 89 ec 0f b6 2c 07 40 c0 c5 04 40 80 f5 5a 48 8b bc 24 a0 00 00 00 48 8b 3f 40 88 2c 37 44 89 e5 4d 89 d4 4c 89 ff 4d 89 df 49 89 da 4c 89 f3 4d 89 ee 4c 8b 2c 24 48 ff c6 49 89 33 48 ff c0 49 89 01 49 8b 04 24 c7 00 bd 44 66 53}  //weight: 10, accuracy: Low
        $x_1_2 = "VigorOnline_StartAndConnect" ascii //weight: 1
        $x_1_3 = "libfabric.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_SMF_2147973622_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.SMF!MTB"
        threat_id = "2147973622"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {89 c8 c1 e8 11 01 c8 89 c1 c1 e9 11 31 c1 89 ca f7 d2 8b 05 5c 5e 0b 00 41 89 c0 41 31 d0}  //weight: 2, accuracy: High
        $x_2_2 = {41 81 c0 93 0f 51 b7 41 31 c0 c1 e8 08 44 31 c0 31 c2 81 f2 e2 05 cd 53 89 54 24 34 31 44 24 34 8b 44 24 34 ba d8 13 39 ac 31 d0 44 8b 44 24 34 44 89 c2 c1 e2 0f 41 29 d0 44 89 c2 c1 ea 0f 44 31 c2 f7 d2 39 c1 0f 8d 7c 3b 00 00 89 d0 c1 e0 0f 89 d1 29 c1}  //weight: 2, accuracy: High
        $x_1_3 = "VigorOnlineRPC_BootstrapPowerOn" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_ADT_2147973819_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.ADT!MTB"
        threat_id = "2147973819"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {48 8d 0d 56 77 03 00 ff 15 ?? ?? ?? ?? 48 8b c8 48 8d 15 56 77 03 00 ff 15 ?? ?? ?? ?? 48 8b d8 48 8d 0d 36 77 03 00 ff 15 ?? ?? ?? ?? 48 8b c8 48 8d 15 46 77 03 00 ff 15 ?? ?? ?? ?? 48 8b f8 48 8d 0d 16 77 03 00 ff 15 ?? ?? ?? ?? 48 8b c8 48 8d 15 36 77 03 00 ff 15 ?? ?? ?? ?? 48 8b f0 48 8b 54 24 48 48 2b 54 24 40 33 c9 41 b9 04 00 00 00 41 b8 00 10 00 00 ff d3}  //weight: 4, accuracy: Low
        $x_1_2 = "tasklist.exe" ascii //weight: 1
        $x_2_3 = "powershell.exe -Command Get-Process" ascii //weight: 2
        $x_3_4 = "umvbr.bin" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_ALD_2147973820_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.ALD!MTB"
        threat_id = "2147973820"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "sosermasn\\x64\\Release\\sosermasn.pdb" ascii //weight: 3
        $x_5_2 = "31.77.168.180" ascii //weight: 5
        $x_4_3 = "piva.exe" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_AD_2147982963_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.AD!MTB"
        threat_id = "2147982963"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 63 c0 48 8b 4d f8 48 01 c1 8b 45 f4 48 63 c0 48 8b 55 10 48 01 c2 8b 45 f4 48 89 4d e8 b9 20 00 00 00 48 89 55 e0 99 f7 f9 48 63 d2 48 8d 05 61 1f 00 00 48 01 d0 48 8b 4d e0 0f be 09 0f be 10 31 d1}  //weight: 2, accuracy: High
        $x_1_2 = {49 89 c2 4c 89 d1 4c 89 da e8 ?? ?? ?? ?? 48 8d 0d 36 1e 00 00 49 89 c9 48 8d 8d 50 fd ff ff 49 89 c8 49 89 c3 48 8d 85 48 fb ff ff 49 89 c2 4c 89 d1 4c 89 da}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DonutLoader_AT_2147984892_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DonutLoader.AT!MTB"
        threat_id = "2147984892"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DonutLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {49 83 c0 01 05 ?? ?? ?? ?? 89 c1 c1 e9 10 89 ca 48 69 d2 ?? ?? ?? ?? 48 c1 ea 23 8d 14 d2 c1 e2 02 29 d1 41 0f b6 14 09 41 88 50 ff 4d 39 d0}  //weight: 1, accuracy: Low
        $x_2_2 = {41 89 d4 41 83 e4 03 01 c8 46 8b bc a4 ?? ?? ?? ?? 41 01 d7 81 ea ?? ?? ?? ?? 44 31 f8 41 01 c0 44 89 c0 45 89 c4 41 c1 ec 05 c1 e0 04 44 31 e0 41 89 d4 41 c1 ec 0b 44 01 c0 41 83 e4 03}  //weight: 2, accuracy: Low
        $x_3_3 = {49 89 c1 4c 89 e1 4c 8d 05 cd 6e 04 00 48 89 84 24 ?? ?? ?? ?? ?? ?? ?? ?? ?? 4c 8d 94 24 00 03 00 00 4d 89 e1 4c 8d 05 c8 6e 04 00 4c 89 d1 ba 00 01 00 00 4c 89 94 24 ?? ?? ?? ?? ?? ?? ?? ?? ?? 48 89 7c 24 20 ba 00 02 00 00 4c 89 e9}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

