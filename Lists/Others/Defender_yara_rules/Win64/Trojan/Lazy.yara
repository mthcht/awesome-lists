rule Trojan_Win64_Lazy_MA_2147838780_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MA!MTB"
        threat_id = "2147838780"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "22"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {e9 80 00 00 00 4d 8b cb eb 02 25 ed 4c 3b db eb 03 3d 0e c3 4c 0f 47 cb eb 03 68 cd 6a 4d 2b d9 eb 02 c0 5b e9 9b 00 00 00 eb 02}  //weight: 10, accuracy: High
        $x_10_2 = {4d 5a b1 4a 92 35 da 32 ad b4 4c d2 d9 6e c6 3b e6 5b 19 27 36 d2 a1 85 ae b5 1d 64 f5 36 b9 4d e3 3a 14 3f 1b 6b ad 6a 5f 9c 8c 49 8b e2 0e ee}  //weight: 10, accuracy: High
        $x_2_3 = "SHGetDiskFreeSpaceA" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MA_2147838780_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MA!MTB"
        threat_id = "2147838780"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "26"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {e9 3d 03 00 00 5b eb 01 45 41 5f eb 01 69 41 5e eb 01 22 41 5d eb 02 19 5a 41 5c eb 03 a0 a0 fd 5e eb 03 0d 23 a5 5f eb 02 65 72 fe 05 3b 04 00 00 eb 03}  //weight: 10, accuracy: High
        $x_10_2 = {4d 5a ef 08 d9 94 7f b3 d9 3f 5f 6b 4a c6 e4 9f 35 8d 93 55 01 79 cd 41 e5 00 6e 53 a5 81 2d c3 67 60 90 8c 0a ab 9e d5 45 70 69 b0 ab bf 5f 3a}  //weight: 10, accuracy: High
        $x_2_3 = "PathMakeUniqueName" ascii //weight: 2
        $x_2_4 = "RegOpenKeyExW" ascii //weight: 2
        $x_2_5 = "WaitMessage" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MB_2147840367_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MB!MTB"
        threat_id = "2147840367"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {5b eb 01 23 41 5f eb 01 25 41 5e eb 02 15 d7 41 5d eb 03 1d 24 cb 41 5c eb 02 be 72 5e eb 03 05 58 f3 5f eb 01 43 fe 05 3b 04 00 00 eb 03 bf f9 11 e9 b3 01 00 00 eb 03 25 87 c2 4d 8b}  //weight: 5, accuracy: High
        $x_5_2 = {4d 5a ef 08 d9 94 7f b3 d9 3f 5f 6b 4a c6 e4 9f 35 8d 93 55 01 79 cd 41 e5 00 6e 53 a5 81 2d c3 67 60 90 8c 0a ab 9e d5 45 70 69 b0 ab bf 5f 3a}  //weight: 5, accuracy: High
        $x_2_3 = "RegisterEventSourceA" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SPRP_2147843102_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SPRP!MTB"
        threat_id = "2147843102"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {48 83 ec 20 44 8b f9 4c 8d 35 2e f0 fd ff 48 83 cf ff 4d 8b e1 49 8b e8 4c 8b ea 4f 8b 94 fe 50 da 08 00 90 4c 8b 1d 31 70 02 00 4d 33 d3 41 8b cb 83 e1 3f 49 d3 ca 4c 3b d7 0f 84}  //weight: 4, accuracy: High
        $x_3_2 = {49 8d 4e 30 45 33 c0 ba a0 0f 00 00 e8 ?? ?? ?? ?? 48 8b 05 ?? ?? ?? ?? 4c 8d 05 ?? ?? ?? ?? 48 8b d5 48 c1 fa 06 4c 89 34 03 48 8b c5 83 e0 3f 48 8d 0c c0 49 8b 04 d0 48 8b 4c c8 28 48 83 c1 02 48 83 f9 02 77 06}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_CAZ_2147843716_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.CAZ!MTB"
        threat_id = "2147843716"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8b 44 24 18 48 63 4c 24 14 0f be 14 08 48 8b 44 24 28 44 8b 44 24 14 48 89 44 24 08 44 89 c0 89 54 24 04 99 41 b8 ?? ?? ?? ?? 41 f7 f8 48 63 ca 8b 54 24 04 4c 8b 4c 24 08 41 33 14 89 41 88 d2 48 8b 4c 24 18 4c 63 5c 24 14 46 88 14 19 8b 44 24 14 83 c0 ?? 89 44 24 14 e9}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_EM_2147847283_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.EM!MTB"
        threat_id = "2147847283"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {47 1d c1 01 48 83 ec 10 48 31 14 24 48 31 d0 83 44 24 08 28}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_EM_2147847283_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.EM!MTB"
        threat_id = "2147847283"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 0f b6 01 80 c0 0e 48 83 c1 01 48 33 d2 4c 0f b6 c0 41 83 e8 01 89 d0 41 3b c0 7f 13 41 83 c0 01 48 63 d0 80 04 11 0d 83 c0 01 41 3b c0 75 f1}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_EM_2147847283_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.EM!MTB"
        threat_id = "2147847283"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Opoafioaeoaigduighadu" ascii //weight: 1
        $x_1_2 = "Ras9ifuoaoifgajdgdi" ascii //weight: 1
        $x_1_3 = "timeGetTime" ascii //weight: 1
        $x_1_4 = "iovsoigioseiogisdj" ascii //weight: 1
        $x_1_5 = "Caoafoawfoiawjgidaj" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_BY_2147847376_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.BY!MTB"
        threat_id = "2147847376"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "ADSisgfioseijgesg" ascii //weight: 1
        $x_1_2 = "IOhjoisadjgfisdjgesig" ascii //weight: 1
        $x_1_3 = "KOiosaediogseiojgsd" ascii //weight: 1
        $x_1_4 = "Moipdeasiogsaedijgsd" ascii //weight: 1
        $x_1_5 = "Cioajsefoieafijae" ascii //weight: 1
        $x_1_6 = "HNafiajfdiaewifjaeji" ascii //weight: 1
        $x_1_7 = "Ijisajfgiesjfijasedfd" ascii //weight: 1
        $x_1_8 = "Noiaifoajifsaijdfds" ascii //weight: 1
        $x_2_9 = "WaitForSingleObject" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((6 of ($x_1_*))) or
            ((1 of ($x_2_*) and 4 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Lazy_BV_2147848229_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.BV!MTB"
        threat_id = "2147848229"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8b 44 24 20 ff c0 89 44 24 20 8b 44 24 48 39 44 24 20 7d 20 48 63 44 24 20 48 8b 4c 24 40 0f be 04 01 83 f0 31 48 63 4c 24 20 48 8b 54 24 28 88 04 0a eb}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_RDD_2147848274_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.RDD!MTB"
        threat_id = "2147848274"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Eriosagfoiasdgasdioh" ascii //weight: 1
        $x_1_2 = "Vaiofaeioufaeughuad" ascii //weight: 1
        $x_1_3 = "timeGetTime" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ABYV_2147848401_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ABYV!MTB"
        threat_id = "2147848401"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Fjiocoivjsfiiqwi" ascii //weight: 2
        $x_2_2 = "Roiaifaejf89ajdigsdcj" ascii //weight: 2
        $x_2_3 = "timeGetTime" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ABAS_2147850012_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ABAS!MTB"
        threat_id = "2147850012"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {f3 0f 7f 45 97 48 89 4d 2f c7 45 a7 c0 cf 86 c9 c7 45 ab c4 c1 c0 cd c7 45 af c0 c2 d5 00 c6 45 b3 01 0f 1f 40 00 66 66 0f 1f 84 00 00 00 00 00 8d 41 97 30 44 0d 97 48 ff c1 48 83 f9 1b 72 f0}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AMAB_2147853391_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AMAB!MTB"
        threat_id = "2147853391"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "C:\\Windows\\System32\\opencv_world470.dll" ascii //weight: 1
        $x_1_2 = "C:\\Windows\\System32\\ds5w_x64.dll" ascii //weight: 1
        $x_1_3 = "cdn.axion.systems/diablo/cf4463f8-6db9-4a8b-9925-16a99a1bdec2.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GMQ_2147892540_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GMQ!MTB"
        threat_id = "2147892540"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 8b f8 48 89 5d 20 48 89 75 28 48 b8 a9 8e ed 20 d1 e2 39 fe 48 89 45 10 48 89 75 18 66 0f 6f 45 10 66 0f ef 45 20 66 0f 7f 45 10 45 33 f6 4c 89 75 b0 48 c7 45 b8 0f 00 00 00 44 88 75 a0}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GMP_2147892746_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GMP!MTB"
        threat_id = "2147892746"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 89 4c 24 68 48 b8 4d f0 90 8a 5b 81 b8 04 48 89 44 24 40 48 89 4c 24 48 66 0f 6f 44 24 40 66 0f ef 44 24 60 66 0f 7f 44 24 40 48 8d 44 24 40 4c 8b c3 0f 1f 44 00 00 49 ff c0 42 80 3c 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ARA_2147892878_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ARA!MTB"
        threat_id = "2147892878"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8b 85 20 01 00 00 48 8b 4d 00 48 8b 49 ?? 0f b6 0c 41 e8 ?? ?? ?? ?? 8b 8d 20 01 00 00 88 44 0d 10 8b 85 20 01 00 00 ff c0 89 85 20 01 00 00 eb b9}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ARA_2147892878_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ARA!MTB"
        threat_id = "2147892878"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {89 c3 80 e3 ?? 80 cb ?? 24 ?? 30 d8 34 ?? 88 05}  //weight: 2, accuracy: Low
        $x_2_2 = {89 c2 80 e2 ?? 80 ca ?? 24 ?? 30 d0 34 ?? 88 05}  //weight: 2, accuracy: Low
        $x_3_3 = "test123123123123" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_3_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Lazy_ARA_2147892878_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ARA!MTB"
        threat_id = "2147892878"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "\\PPLKiller.pdb" ascii //weight: 2
        $x_2_2 = "\\Temp\\RTCore64.sys" ascii //weight: 2
        $x_2_3 = "disablePPL" ascii //weight: 2
        $x_2_4 = "disableLSAProtection" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

rule Trojan_Win64_Lazy_GNT_2147895097_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GNT!MTB"
        threat_id = "2147895097"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8d 56 6c 48 8b 4d 28 66 0f 7f 45 40 48 89 45 38 4c 89 75 50 ff 15 ?? ?? ?? ?? 48 8d 4d 10 48 89 45 58 ff 15 ?? ?? ?? ?? 48 89 74 24 58 4c 8d 05 ?? ?? ?? ?? 48 89 5c 24 50 41 b9 ?? ?? ?? ?? 48 89 74 24 48 49 8b d6 48 89 74 24 40 33 c9 89 74 24}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_NLS_2147895470_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.NLS!MTB"
        threat_id = "2147895470"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {eb 05 48 ff c9 75 be 48 83 ec 28 48 8d be ?? ?? ?? ?? 8b 07 09 c0 74 4a 8b 5f 04 48 8d 8c 30 ?? ?? ?? ?? 48 01 f3 48 83 c7 08 ff 96 0c d2 00 00 48 95 8a 07 48 ff c7 08 c0 74 d7}  //weight: 5, accuracy: Low
        $x_1_2 = "WowOpO.TXT" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AX_2147896932_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AX!MTB"
        threat_id = "2147896932"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {89 c8 f7 d0 21 d0 f7 d2 89 d3 31 cb 21 d3 21 d1 09 c1 89 d8 f7 d0 89 ca f7 d2 89}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AX_2147896932_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AX!MTB"
        threat_id = "2147896932"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {45 33 c9 44 0f b7 84 24 10 02 00 00 48 8b 94 24 08 02 00 00 48 8b 8c 24 c8 00 00 00 ff 15 ?? ?? ?? ?? 48 89 84 24 d0 00 00 00 48 83 bc 24 d0 00 00 00 00 75}  //weight: 1, accuracy: Low
        $x_1_2 = "payload.bin" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ALZ_2147897081_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ALZ!MTB"
        threat_id = "2147897081"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 83 ec 28 48 8d 0d f5 e2 00 00 31 d2 ff 15}  //weight: 1, accuracy: High
        $x_1_2 = {48 8d 0d c6 e2 00 00 31 d2 ff 15 be df 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_NLA_2147897388_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.NLA!MTB"
        threat_id = "2147897388"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 8d 0d 75 31 1e 00 48 8b 01 48 05 ?? ?? ?? ?? 48 89 41 10 48 89 41 ?? e8 7f 43 00 00 48 8d 3d ?? ?? ?? ?? e8 f3 41 00 00 48 8b 1d 24 66 23 00}  //weight: 5, accuracy: Low
        $x_1_2 = "NZRB.x" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_NLA_2147897388_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.NLA!MTB"
        threat_id = "2147897388"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 8d 50 02 33 c9 48 8b 03 ff 15 ?? ?? ?? ?? e8 13 07 00 00 48 8b d8 48 83 38 00 74 14}  //weight: 5, accuracy: Low
        $x_5_2 = {48 8d 4c 24 20 e8 1e e6 ff ff 48 8d 15 5f 9a 04 00 48 8d 4c 24 ?? e8 dd 1e 00 00 cc 33 c0}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_NL_2147899138_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.NL!MTB"
        threat_id = "2147899138"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 85 ff 48 0f 44 f8 33 c0 48 83 ff e0 77 18 48 8b 0d ?? ?? ?? ?? 8d 50 08 4c 8b c7}  //weight: 2, accuracy: Low
        $x_2_2 = {75 b7 48 8b 1d ?? ?? ?? ?? 48 8b cb e8 c8 17 ff ff 48 83 25 9c 9e 0e 00 00 48 83 27 ?? c7 05 8a c6 0e 00 01 00 00 00 33 c0}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_NL_2147899138_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.NL!MTB"
        threat_id = "2147899138"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 83 c3 10 48 85 db 74 35 8b 4d 60 44 8b cf 44 89 74 24 28 4c 8b c6 ba 01 00 00 00 48 89 5c 24 20 ff 15 20 c1 01 00 33 ff 85 c0 75 39 48 8d 4b f0 81 39 dd}  //weight: 2, accuracy: High
        $x_1_2 = {33 c0 48 8b 4d 00 48 33 cd e8 bb 05 00 00 48 8b 5d 30 48 8b 75 38 48 8b 7d 40 4c 8b 6d 48 48 8d 65 10}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_NL_2147899138_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.NL!MTB"
        threat_id = "2147899138"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "ConsoleApplication2.pdb" ascii //weight: 1
        $x_1_2 = "download/football.txt" ascii //weight: 1
        $x_1_3 = "mysuperstackoverflow" ascii //weight: 1
        $x_1_4 = "156.245.19.127" ascii //weight: 1
        $x_1_5 = "InternetReadFile" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_NL_2147899138_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.NL!MTB"
        threat_id = "2147899138"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Killing self" ascii //weight: 1
        $x_1_2 = "Restarting self" ascii //weight: 1
        $x_1_3 = "CMD session closed" ascii //weight: 1
        $x_1_4 = "C:\\Users\\localadmin\\Downloads\\Lilith-master\\Lilith-master\\x64\\Release\\Lilith.pdb" ascii //weight: 1
        $x_1_5 = "CMD session opened" ascii //weight: 1
        $x_1_6 = "Xe#vLLD PDB" ascii //weight: 1
        $x_1_7 = "lilithRELEASE.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_RA_2147900176_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.RA!MTB"
        threat_id = "2147900176"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "bardg\\Documents\\diablo\\client\\bin\\x64\\Release\\client.pdb" ascii //weight: 5
        $x_1_2 = "a={|vwjdd(fmkm{{izq(egl" ascii //weight: 1
        $x_1_3 = "ajTSYRJNanDNI.JGOLBA" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_RB_2147900681_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.RB!MTB"
        threat_id = "2147900681"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "GOfKoBH.(*X_Exr0VpkD).pxroc1" ascii //weight: 1
        $x_1_2 = {1b 48 8b 05 50 b4 57 00 49 89 43 08 48 89 1d 45}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_RC_2147900682_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.RC!MTB"
        threat_id = "2147900682"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {e2 99 ea f4 6e c4 16 cf f3 6b e8 b5 97 f8 0e 21}  //weight: 1, accuracy: High
        $x_1_2 = "IooHIsa1BYJ.(*AyxWYUb).IsLoopback" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_RC_2147900682_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.RC!MTB"
        threat_id = "2147900682"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 ba 00 10 00 00 00 00 00 00 49 b8 ?? ?? 00 00 00 00 00 00 65 48 8b 04 25 60 00 00 00 48 8b 40 10 48 01 c2 49 01 c0 4c 8b ca 48 31 0a 48 83 c2 08 49 3b d0 72 f4 41 ff e1}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_DAS_2147901192_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.DAS!MTB"
        threat_id = "2147901192"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {80 74 24 27 ?? 34 ?? c6 44 24 20 30 88 44 24 28 48 8d 44 24 20 49 ff c0 42 80 3c 00 00 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_NY_2147902078_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.NY!MTB"
        threat_id = "2147902078"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 c9 48 03 cf 48 8d 55 e0 41 b8 ?? ?? ?? ?? e8 0d 40 00 00 85 c0 74 14 ff c3 48 63 cb 48 81 f9 00 e0 0e 00}  //weight: 5, accuracy: Low
        $x_1_2 = "StickyNotes" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ZBA_2147902338_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ZBA!MTB"
        threat_id = "2147902338"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 ff c0 49 63 c8 42 0f b6 04 09 42 88 04 0e 48 8b 44 24 ?? 88 14 01 4c 8b 4c 24 ?? 42 0f b6 0c 0e 48 03 ca 0f b6 c1 42 0f b6 0c 08 41 30 0c 1b 49 ff c3 49 81 fb e7 d6 07 00 72}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AMMC_2147905230_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AMMC!MTB"
        threat_id = "2147905230"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Stop Trying To Reverse You No Life Faggot!" ascii //weight: 2
        $x_2_2 = "You are running this program already" ascii //weight: 2
        $x_2_3 = "type=checkblacklist" ascii //weight: 2
        $x_2_4 = "xxxx?xxxx????xxx" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AD_2147905684_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AD!MTB"
        threat_id = "2147905684"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {44 8a 04 11 41 30 c0 44 88 84 0d ?? ?? ?? ?? 48 ff c1 04 1f 48 83 f9}  //weight: 11, accuracy: Low
        $x_9_2 = {8a 54 0d e0 32 14 08 88 94 0d ?? ?? ?? ?? 48 ff c1 48 81 f9}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AD_2147905684_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AD!MTB"
        threat_id = "2147905684"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {48 83 f8 0d 0f 82 49 01 00 00 49 8d 40 0d 48 89 84 24 40 01 00 00 48 8d 9c 24 30 01 00 00 48 83 f9 0f 48 0f 47 9c 24 30 01 00 00 4c 3b fb 0f 86 da 00 00 00 49 8d 04 18 4c 3b f0 0f 87 cd 00 00 00 49 3b de 0f 87 bc 00 00 00 49 8b fc e9 c1 00 00 00 bb 28}  //weight: 6, accuracy: High
        $x_2_2 = "completed (SHELL_EXEC pid=" ascii //weight: 2
        $x_2_3 = "server rejected saved credentials; registering again on the next loop" ascii //weight: 2
        $x_1_4 = "payload" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AV_2147905831_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AV!MTB"
        threat_id = "2147905831"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4c 21 cb 48 09 fb 48 21 c8 4c 21 ca 48 09 c2 48 31 da 48 09 f1 48 f7 d1 48 09 d1 48 b8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AV_2147905831_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AV!MTB"
        threat_id = "2147905831"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 01 fe c8 88 01 48 ff c1 48 ff ca 75 f1}  //weight: 1, accuracy: High
        $x_1_2 = "SDHEHREJRIET7IJYRIK7Y7I6UKKTHKJHTGKG" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AV_2147905831_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AV!MTB"
        threat_id = "2147905831"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {49 39 c5 74 ?? 8a 8c 04 ?? ?? ?? ?? 41 30 0c 04 48 ff c0 eb}  //weight: 5, accuracy: Low
        $x_4_2 = {48 83 f8 05 74 ?? 42 8a 0c 30 42 32 0c 18 88 8c 04 ?? ?? ?? ?? 48 ff c0 eb}  //weight: 4, accuracy: Low
        $x_1_3 = "Hook Triggered" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AE_2147906062_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AE!MTB"
        threat_id = "2147906062"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {49 8d 04 2c 48 8b 50 08 4c 8b 18 4c 31 ca 4d 31 d3 4c 09 da 0f 85}  //weight: 1, accuracy: High
        $x_1_2 = {4a 00 50 01 4a 00 e8 54 4d 00 28 f8 18 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_EE_2147906109_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.EE!MTB"
        threat_id = "2147906109"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "-workspace.pdb" ascii //weight: 1
        $x_1_2 = "start cmd /C \"color b && title Error && echo" ascii //weight: 1
        $x_1_3 = "certutil -hashfile " ascii //weight: 1
        $x_1_4 = "&& timeout /t 5" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GZY_2147906185_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GZY!MTB"
        threat_id = "2147906185"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {49 03 c6 4c 89 64 24 ?? 48 89 45 ?? ff 15 ?? ?? ?? ?? 48 8b 4c 24 ?? 48 8d 54 24 ?? ff 15 ?? ?? ?? ?? 48 8b 4c 24 ?? ff 15 ?? ?? ?? ?? 49 8b cd e8}  //weight: 5, accuracy: Low
        $x_5_2 = {44 8b 03 8b 53 f8 4d 03 c5 44 8b ?? fc 49 03 d6 48 8b 4c 24 ?? 4c 89 64 24 ?? ff 15 ?? ?? ?? ?? 0f b7 46 ?? 48 8d 5b ?? ff c7 3b f8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GZZ_2147906216_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GZZ!MTB"
        threat_id = "2147906216"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {41 5f 41 5e 41 5d 41 5c 5f 5e 5d c3 30 40 02 00 91 40 02 00 91 40 02 00 45 40 02 00 45 40 02 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GZZ_2147906216_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GZZ!MTB"
        threat_id = "2147906216"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {80 74 24 21 39 80 74 24 22 3a 80 74 24 23 3b 80 74 24 24 3c 80 74 24 25 3d 80 74 24 26 3e 80 74 24 27 3f 66 89 4c 24 28 80 f1 40 80 74 24 29 41 34 42 c6 44 24 20 58 88 44 24 2a 48 8d 44 24 20 88 4c 24 28 0f 1f 44 00 00 49 ff c0 42 80 3c 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_CN_2147906367_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.CN!MTB"
        threat_id = "2147906367"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {74 4e 80 35 ?? ?? ?? 00 35 80 35 ?? ?? ?? 00 36 80 35 ?? ?? ?? 00 37 80 35 ?? ?? ?? 00 38 80 35 ?? ?? ?? 00 39 80 35 ?? ?? ?? 00 3a 80 35 ?? ?? ?? 00 3b 80 35 ?? ?? ?? 00 3c 80 35 ?? ?? ?? 00 3d 80 35 ?? ?? ?? 00 3e 34 3f 88 05}  //weight: 5, accuracy: Low
        $x_5_2 = {74 4e 80 35 ?? ?? ?? 00 31 80 35 ?? ?? ?? 00 32 80 35 ?? ?? ?? 00 33 80 35 ?? ?? ?? 00 34 80 35 ?? ?? ?? 00 35 80 35 ?? ?? ?? 00 36 80 35 ?? ?? ?? 00 37 80 35 ?? ?? ?? 00 38 80 35}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Lazy_RK_2147906788_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.RK!MTB"
        threat_id = "2147906788"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {33 c9 49 89 43 b8 49 89 4b c0 48 8d 05 ?? ?? ?? ?? 49 89 4b d0 4d 8d 4b b8 49 89 4b d8 48 8b da 49 89 4b e0 44 8d 41 01 49 89 43 c8 89 4c 24 50 49 89 4b f0 48 8b cf}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_RK_2147906788_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.RK!MTB"
        threat_id = "2147906788"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "PenaJ\\Downloads\\Osiris\\output\\build\\osiris.pdb" ascii //weight: 1
        $x_1_2 = "start cmd /C \"color b && title Error && echo" ascii //weight: 1
        $x_1_3 = "certutil -hashfile " ascii //weight: 1
        $x_1_4 = "&& timeout /t 5" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KAF_2147907243_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KAF!MTB"
        threat_id = "2147907243"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0f b7 00 0f b7 8c 24 ?? ?? ?? ?? 33 c1 0f b7 8c 24}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ACC_2147907647_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ACC!MTB"
        threat_id = "2147907647"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {f7 e9 03 d1 c1 fa 05 8b c2 c1 e8 ?? 03 d0 0f be c2 6b d0 33 0f b6 c1 ff c1 2a c2 04 36 41 30 40 ff 83 f9 1d 7c}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AMMH_2147907937_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AMMH!MTB"
        threat_id = "2147907937"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {66 d3 ea 45 02 c0 80 e2 01 44 0a c2 41 0f b7 d2 66 d3 ea 45 02 c0 0f b7 4d 6f 80 e2 01 44 0a c2 44 88 07 48 ff c7 49 83 e9 01 0f 85}  //weight: 1, accuracy: High
        $x_1_2 = {0f b7 43 0e 48 83 eb 10 66 31 45 ?? 45 3b f7 0f 8e}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SZ_2147908624_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SZ!MTB"
        threat_id = "2147908624"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Loading Blocker: " ascii //weight: 1
        $x_1_2 = "Close Modern Warfare Before You Load The Driver" ascii //weight: 1
        $x_1_3 = "Loader.pdb" ascii //weight: 1
        $x_1_4 = "taskkill /FI \"IMAGENAME eq dnSpy.exe" ascii //weight: 1
        $x_1_5 = "taskkill /FI \"IMAGENAME eq HTTPDebuggerUI.exe" ascii //weight: 1
        $x_1_6 = "taskkill /FI \"IMAGENAME eq ida.exe" ascii //weight: 1
        $x_1_7 = "URLDownloadToFileA" ascii //weight: 1
        $x_1_8 = "Blocker Injector1" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AG_2147908974_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AG!MTB"
        threat_id = "2147908974"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {49 ff c0 48 8d 52 01 48 c1 e8 ?? 0f b6 c8 49 8b c1 48 c1 e8 ?? 49 81 e9 ?? ?? ?? ?? 42 32 04 19 32 42 ff 34 ?? 88 42 ff 49 83 ea 01 75}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_RO_2147909169_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.RO!MTB"
        threat_id = "2147909169"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 31 f5 41 5e 55 81 34 24 91 87 ff 5d 59 81 f1 91 87 ff 5d 5d 44 01 f1 41 5e 48 81 ec 08 00 00 00 41 56 8f 04 24}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AH_2147909902_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AH!MTB"
        threat_id = "2147909902"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {f7 ee 03 d6 c1 fa ?? 8b c2 c1 e8 ?? 03 d0 0f b7 c2 6b c8 ?? 0f b7 c6 66 2b c1 66 83 c0 ?? 66 31 07 ff c6 83 fe ?? 7c}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AH_2147909902_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AH!MTB"
        threat_id = "2147909902"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "cmd.exe /c ping 127.0.0.1 -n 3 >nul && del /f /q " ascii //weight: 40
        $x_30_2 = "inject_helper_x64.exe" ascii //weight: 30
        $x_20_3 = "extract_keys_x64.dll" ascii //weight: 20
        $x_10_4 = "[V20_NO_KEY]" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AH_2147909902_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AH!MTB"
        threat_id = "2147909902"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "[UAC] VULNERABLE - limited admin token (IL=%s)" ascii //weight: 30
        $x_20_2 = "[UAC] default token (IL=%s) - not local admin, UAC bypass unavailable" ascii //weight: 20
        $x_10_3 = "[*] no AS-REP roastable accounts found" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_RS_2147910167_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.RS!MTB"
        threat_id = "2147910167"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 8b c4 41 f7 e0 41 8b c0 2b c2 d1 e8 03 c2 c1 e8 05 0f be c0 6b c8 ?? 41 8a c0 2a c1 41 02 c7 41 30 01 44 03 c7 4c 03 cf 41 83 f8 ?? 7c d1}  //weight: 1, accuracy: Low
        $x_1_2 = "khxdled\\santo\\build\\santo.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_RT_2147910168_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.RT!MTB"
        threat_id = "2147910168"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 8b c4 41 f7 e0 c1 ea ?? 0f be c2 6b c8 ?? 41 8a c0 2a c1 41 02 c7 41 30 01 44 03 c7 4c 03 cf 41 83 f8 11 7c da}  //weight: 1, accuracy: Low
        $x_1_2 = "khxdled\\santo\\build\\santo.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_RU_2147911217_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.RU!MTB"
        threat_id = "2147911217"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 0f af f8 49 8b c2 48 f7 e7 48 c1 ea 07 48 69 c2 ?? ?? ?? ?? 48 2b f8 41 8a c8 80 e1 07 c0 e1 03 48 0f be 95 ?? ?? ?? ?? 48 d3 fa 40 32 fa 49 8b c2 49 f7 e1 48 c1 ea 07 48 69 c2 ?? ?? ?? ?? 49 8b c9 48 2b c8 40 32 f9 42 30 bc 05 ?? ?? ?? ?? 4d 03 c3 4c 03 cb}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_RW_2147911806_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.RW!MTB"
        threat_id = "2147911806"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8a 00 41 b8 81 00 00 00 89 c2 4c 89 c1 41 89 c0 41 80 e0 0f c0 ea 04 45 8d 48 30 45 8d 58 37 41 80 f8 0a 45 0f b6 c1 45 0f b6 cb 45 0f 42 c8 44 88 4c 0c 26}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_RW_2147911806_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.RW!MTB"
        threat_id = "2147911806"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8d 04 b7 48 05 14 01 00 00 48 89 84 24 f0 00 00 00 8b 40 fc 89 84 24 ac 00 00 00 48 6b c6 18 48 8d 14 07 48 83 c2 20 48 89 94 24 f8 00 00 00 48 8b 42 f8 48 8d 8c 24 d0 00 00 00 48 89 41 10}  //weight: 1, accuracy: High
        $x_1_2 = "Lazy instance has previously been poisonedOnce" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_HNC_2147912001_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.HNC!MTB"
        threat_id = "2147912001"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {76 61 64 67 61 65 6c 61 64 69 61 64 64 61 83 a5 a2 a3 a6 55 6d 55 64 67 61 65 6c 61 66 63}  //weight: 1, accuracy: High
        $x_1_2 = {96 62 64 56 54 88 99 a7 a8 7d 78 71 56 56 63 72 41 3e b0 84 00 00 5a 85 00 00 66 64 69 73 6b 2e 65 78 65}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ZZ_2147912273_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ZZ!MTB"
        threat_id = "2147912273"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 0f b7 0c 11 66 33 cb 66 89 0a 48 8d 52 02 49 83 e8 01 75}  //weight: 1, accuracy: High
        $x_1_2 = "hdfzpysvpzimorhk" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AMAA_2147912717_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AMAA!MTB"
        threat_id = "2147912717"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0f b6 0b 49 8d 14 18 48 83 fa 64 73 ?? 0f b6 c1 80 e9 ?? 34 ?? 0f b6 c9 f6 c2 ?? 0f b6 c0 0f 45 c8 49 8b c1 48 8b d3 88 0c 03 48 ff c3 49 8d 04 18 49 3b c2 72}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AMAD_2147912887_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AMAD!MTB"
        threat_id = "2147912887"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0f b6 09 33 c8 8b c1 e9 [0-30] 88 01 8b 44 24 08}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AMAD_2147912887_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AMAD!MTB"
        threat_id = "2147912887"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 0f b6 08 43 8d 14 10 0f b6 c1 4d 8d 40 ?? 34 ?? 80 e9 ?? f6 c2 ?? 0f b6 c0 0f b6 c9 0f 45 c8 4b 8d 04 02 43 88 4c 18 ?? 49 3b c1 72}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AJ_2147913159_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AJ!MTB"
        threat_id = "2147913159"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {1a 07 03 d7 ff e7 3e 32 31}  //weight: 4, accuracy: High
        $x_6_2 = {54 49 26 08 0c c8 0c f2 22 22 66 32 f4 df 6e}  //weight: 6, accuracy: High
        $x_10_3 = {63 6a 48 48 46 47 3c ?? 30 37 30 23 23 1a}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AI_2147913601_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AI!MTB"
        threat_id = "2147913601"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {69 2b 95 94 e8 07 39 bf 8e bc 44 5a 9d 8d 01 1d 82 5d 41 97 b0 95 b8 50 4e 91 d6 79 5a 95 25 f2 54 9e 08 f9 74 41}  //weight: 2, accuracy: High
        $x_2_2 = {56 bf 7e c6 1d 0f f3 38 02 00 00 80 71 79 82 d1 6f 46 9d 05 79 f1 25 a1 b6 68 11 3e 4e 6e 8d 22}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GPD_2147915116_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GPD!MTB"
        threat_id = "2147915116"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c6 45 fc 01 0f b7 c8 66 2b ca 66 31 4c 45 d0 48 ff c0 48 83 f8 15 72 ec c6 45 fc 00 48 8d 45 d0 49 c7 c0 ff ff ff ff 49 ff c0 66 42 83 3c 40 00 75 f5}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GZM_2147915879_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GZM!MTB"
        threat_id = "2147915879"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 d2 c7 45 f0 38 02 00 00 8d 4a 02 ff 15 ?? ?? ?? ?? 48 8b c8 48 8d 55 f0 48 8b d8 ff 15 ?? ?? ?? ?? 83 f8 01 ?? ?? 48 8d 55 f0 48 8b cb ff 15 ?? ?? ?? ?? 83 f8 01 75}  //weight: 5, accuracy: Low
        $x_1_2 = {9b 4e 4b 73 66 cf 4e 72 9b 4e 4a 73 e7 cf 4e 72 9b 4e 4d 73 ed cf 4e 72 eb cf 4e 72 e9 cf 4e 72 ed 4e 4b 73 c3 cf 4e 72 ed 4e 4a 73 fb cf 4e 72}  //weight: 1, accuracy: High
        $x_1_3 = {43 56 45 2d 32 30 32 34 2d 33 30 30 38 38 5c 78 36 34 5c 52 65 6c 65 61 73 65 5c 70 6f 63 2e 70 64 62 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_WCD_2147916494_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.WCD!MTB"
        threat_id = "2147916494"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "Go build ID: \"a2XE2MdOg2bFzkApzkl9/" ascii //weight: 5
        $x_5_2 = "Go build ID: \"4B8-iyNma34aKyyPriEp/" ascii //weight: 5
        $x_1_3 = "DeleteSelf" ascii //weight: 1
        $x_1_4 = "InjectProcessRemote" ascii //weight: 1
        $x_1_5 = "DllInjectSelf" ascii //weight: 1
        $x_1_6 = "Steal_token" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 4 of ($x_1_*))) or
            ((2 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Lazy_NK_2147916633_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.NK!MTB"
        threat_id = "2147916633"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {43 00 3a 00 5c 00 55 00 73 00 65 00 72 00 73 00 5c 00 [0-48] 5c 00 73 00 72 00 63 00 5c 00 78 00 36 00 34 00 5c 00 52 00 65 00 6c 00 65 00 61 00 73 00 65 00 5c 00 74 00 75 00 6c 00 70 00 69 00 63 00 61 00 6c 00 2e 00 70 00 64 00 62 00}  //weight: 3, accuracy: Low
        $x_3_2 = {43 3a 5c 55 73 65 72 73 5c [0-48] 5c 73 72 63 5c 78 36 34 5c 52 65 6c 65 61 73 65 5c 74 75 6c 70 69 63 61 6c 2e 70 64 62}  //weight: 3, accuracy: Low
        $x_2_3 = "Fontello project" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Lazy_WC_2147917645_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.WC!MTB"
        threat_id = "2147917645"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Go build ID:" ascii //weight: 1
        $x_1_2 = "navegador/logger.Configure" ascii //weight: 1
        $x_1_3 = "main.Execute" ascii //weight: 1
        $x_1_4 = "navegador/cmd/navegador" ascii //weight: 1
        $x_1_5 = "navegador/logger.(*Logger).SetVerbose" ascii //weight: 1
        $x_1_6 = "YsImfSBoP9QPYL0xyKJPq0gcaJdG3rInoqxTWbfQu9M=" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GPB_2147917860_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GPB!MTB"
        threat_id = "2147917860"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Software\\Bivaji Coms\\BivaApp" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GBN_2147919382_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GBN!MTB"
        threat_id = "2147919382"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {66 f7 df 41 32 f3 41 80 ea 9f 4e 8d 5c 1c 30 4d 8b 54 43 f8}  //weight: 5, accuracy: High
        $x_5_2 = {48 b8 d3 6d 18 e2 b2 55 66 d6 48 89 44 24 40 48 89 4c 24 48 66 0f 6f 44 24 40 66 0f ef 44 24 60 66 0f 7f 44 24 40 48 8d 44 24 40 4c 8b c3 0f 1f 44 00 00 49 ff c0 42 80 3c 00 00 75}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_TZ_2147919801_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.TZ!MTB"
        threat_id = "2147919801"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Go build ID:" ascii //weight: 2
        $x_2_2 = "ThunderKitty-Grabber" ascii //weight: 2
        $x_2_3 = "tokengrabber.SetTelegramCredentials" ascii //weight: 2
        $x_2_4 = "tokengrabber.init" ascii //weight: 2
        $x_2_5 = "tokengrabber.SendDMViaAPI" ascii //weight: 2
        $x_1_6 = "tokengrabber.sendMessage" ascii //weight: 1
        $x_1_7 = "defender.Disable" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_CZ_2147919987_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.CZ!MTB"
        threat_id = "2147919987"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "utils/browsers.History" ascii //weight: 1
        $x_2_2 = "ThunderKitty-Grabber/utils/browsers.Login" ascii //weight: 2
        $x_2_3 = "ThunderKitty-Grabber/utils/tokengrabber.init" ascii //weight: 2
        $x_1_4 = "browsers.dataBlob" ascii //weight: 1
        $x_1_5 = "defender.Disable" ascii //weight: 1
        $x_1_6 = "browsers.CreditCard" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_WZ_2147920150_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.WZ!MTB"
        threat_id = "2147920150"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 0f b6 c1 44 01 c0 41 d3 e0 0f b6 0d ?? ?? ?? ?? 44 01 c0 44 0f b6 0a 0f b6 0d ?? ?? ?? ?? 44 30 c9 48 ff c2 41 89 c0 80 f9 65 75}  //weight: 5, accuracy: Low
        $x_5_2 = {0f b6 d2 c1 e2 08 01 c2 0f b6 05 ?? ?? ?? ?? 83 f0 5a c1 e0 10 01 d0 0f b6 15 ?? ?? ?? ?? 83 f2 73 c1 e2 18 01 c2 01 ca 48 63 c1 0f b6 0d ?? ?? ?? ?? 80 f1 18 88 4c 04 60}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Lazy_GXB_2147920185_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GXB!MTB"
        threat_id = "2147920185"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {66 0f 6e c8 66 0f 73 f9 0e 66 0f eb cb 66 0f db ce 66 0f 6f d6 66 0f df d0 66 0f eb d1 66 0f 6f c2 66 0f fc 05 ?? ?? ?? ?? 66 0f 6f c8 66 0f da 0d ?? ?? ?? ?? 66 0f 74 c8 66 0f db 0d ?? ?? ?? ?? 66 0f eb ca f3 0f 7f 0c 2f 48 8d 45 10 48 83 c5 20 4c 39 e5 48 89 c5 0f 86}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_DA_2147920317_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.DA!MTB"
        threat_id = "2147920317"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4c 8b 07 49 8b c6 48 f7 e1 48 c1 ea 03 48 6b c2 0f 48 2b c8 0f b6 44 0c 20 43 32 04 0a 43 88 04 02 41 ff c3 49 ff c2 49 63 cb 48 3b 4b 10}  //weight: 1, accuracy: High
        $x_1_2 = {48 8b 0f 49 8b c6 49 f7 e1 48 c1 ea 02 48 8d 04 52 48 03 c0 4c 2b c8 42 0f b6 44 0d b7 43 32 04 02 41 88 04 0a 41 ff c3 49 ff c2 4d 63 cb 4c 3b 4b 10}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Lazy_IZ_2147920730_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.IZ!MTB"
        threat_id = "2147920730"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Go build ID:" ascii //weight: 2
        $x_2_2 = "eO9FjRExQ9G9I3RTzDAEYhuS5KFy5RYudrnCvKSr8Z0=" ascii //weight: 2
        $x_1_3 = "ILa9j1onAAMadBsyyUJv5cack8Y1WT26yLj/V+ulKp8=" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_RZ_2147921606_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.RZ!MTB"
        threat_id = "2147921606"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Go buildinf:" ascii //weight: 2
        $x_2_2 = "/thesunwave/pososyamba_bot" ascii //weight: 2
        $x_1_3 = "mTUQ2QPcCF65D8a5eeKxIAqOPcrxsxO6CzHR4s0" ascii //weight: 1
        $x_1_4 = "zPAT6CGy6wXeQ7NtTnaTerfKOsV6V6F8agHXFiazDkg" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GMN_2147921670_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GMN!MTB"
        threat_id = "2147921670"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 89 08 66 89 5c 24 68 48 89 5c 24 6e 48 89 5c 24 76 33 c0 66 89 44 24 6b 88 44 24 6d 66 89 44 24 6e 88 44 24 70 66 89 44 24 71 88 44 24 73 66 89 44 24 74 88 44 24 76 66 89 44 24 77 88 44 24 79 66 89 44 24 7a 88 44 24 7c 89 5c 24 34 89 5c 24 64 0f 28 44 24 20 66 0f 7f 44 24 20 4c 8d 85 b0 01 00 00 48 8d 54 24 20 48 8d 4c 24 30}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ROW_2147921725_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ROW!MTB"
        threat_id = "2147921725"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {41 f7 e0 c1 ea 04 0f be c2 6b c8 32 41 8a c0 2a c1 04 32 41 30 01 41 ff c0 49 ff c1 41 83 f8 02 7c d9}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GM_2147922335_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GM!MTB"
        threat_id = "2147922335"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "ChromeFuckNewCookies" ascii //weight: 2
        $x_2_2 = "/c timeout /t 10 & del /f /q" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MBXY_2147922343_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MBXY!MTB"
        threat_id = "2147922343"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b c8 c1 e9 1e 33 c8 69 c1 65 89 07 6c 03 c2 89 84 94 84 0c 00 00 48 ff c2 48 81 fa 70 02 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AMZ_2147922650_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AMZ!MTB"
        threat_id = "2147922650"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8b 04 24 48 8b 4c 24 10 8a 54 24 0f 32 14 01 88 14 01 48 83 c0 01 48 89 44 24 18}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GZT_2147922878_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GZT!MTB"
        threat_id = "2147922878"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {49 8b c9 66 90 8d 41 8b 30 04 0a 48 ff c1 48 83 f9 0c 72 f1 c6 42 0d 00 4c 89 4d a8 48 8d 42 0c 48 3b d0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AL_2147924227_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AL!MTB"
        threat_id = "2147924227"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {33 c2 69 d0 93 01 00 01 0f b6 41 ff e9}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MBXX_2147925166_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MBXX!MTB"
        threat_id = "2147925166"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "Desktop\\solo\\examples\\example_win32_directx11\\Release\\calculator.p" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_NM_2147925657_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.NM!MTB"
        threat_id = "2147925657"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {58 48 89 c3 48 ff c0 48 2d 00 10 3e 00 48 2d 24 2f 0c 10 48 05 1b 2f 0c 10}  //weight: 1, accuracy: High
        $x_2_2 = {80 3b cc 75 ?? c6 03 00 bb 00 10 00 00 68 d0 18 0e 31 68 18 e3 2b 4f 53 50 e8 ?? ?? ?? ?? 48 83 c0 14 48 89 44 24 10 5b}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SOK_2147925845_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SOK!MTB"
        threat_id = "2147925845"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {f7 eb 03 d3 c1 fa 05 8b c2 c1 e8 ?? 03 d0 0f be c2 6b c8 33 0f b6 c3 ff c3 2a c1 04 37 41 30 40 ff 83 fb 17 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_THK_2147925871_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.THK!MTB"
        threat_id = "2147925871"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {c0 e1 02 49 8b d1 48 d3 ea 66 41 23 d6 42 ?? ?? 44 44 50 66 33 d0 41 0f b7 c0 66 41 2b c2 66 33 d0 66 ?? ?? 54 44 50 49 ff c0 49 83 f8 22 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ZZK_2147925955_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ZZK!MTB"
        threat_id = "2147925955"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8d 50 7a 30 14 08 48 ff c0 48 83 f8 0a 72 f1}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GTZ_2147926142_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GTZ!MTB"
        threat_id = "2147926142"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {55 48 89 e5 48 83 ec ?? 41 81 f1 ?? ?? ?? ?? 48 83 ec ?? 8b f0 41 81 f2 ?? ?? ?? ?? 33 c0 48 83 c0}  //weight: 10, accuracy: Low
        $x_10_2 = {55 48 89 e5 48 83 ec ?? 33 c0 41 81 f0 ?? ?? ?? ?? 41 81 f1 ?? ?? ?? ?? 8b c8 41 81 f2 ?? ?? ?? ?? 48 83 c0}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Lazy_GNS_2147927754_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GNS!MTB"
        threat_id = "2147927754"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {66 30 03 49 89 dc 00 5b ?? 01 64 24 ?? 41 5c 0c ?? 85 38}  //weight: 5, accuracy: Low
        $x_5_2 = {44 67 31 20 51 10 10 86 0e}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_YAF_2147927862_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.YAF!MTB"
        threat_id = "2147927862"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {41 0f b6 17 8b cb 48 33 d1 c1 eb 08 0f b6 ca 49 ff c7 33 5c 8c 40 48 85 ed}  //weight: 5, accuracy: High
        $x_5_2 = "Software\\Yuwei Qusi\\Oovi Appc" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_YAG_2147927871_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.YAG!MTB"
        threat_id = "2147927871"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 8d 3f 32 c3 48 8d 3f 48 8d 3f 48 8d 3f 2a c3 48 8d 3f 48 8d 3f 48 8d 3f 48 8d 3f 32 c3 48 8d 3f 2a c3 48 8d 3f}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AMCP_2147927902_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AMCP!MTB"
        threat_id = "2147927902"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {33 d2 33 c9 ff 15 [0-30] 33 d2 33 c9 ff 15 [0-30] 45 33 c0 48 8d 15 ?? ?? ?? ?? 33 c9 ff 15 [0-30] 33 d2 ff 15}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_TYC_2147928518_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.TYC!MTB"
        threat_id = "2147928518"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {f7 e1 c1 ea 04 0f be c2 6b d0 34 0f b6 c1 ff c1 2a c2 04 ?? 41 30 40 ff 83 f9 0c 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_NP_2147928692_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.NP!MTB"
        threat_id = "2147928692"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "cmd.exe /c {}" ascii //weight: 2
        $x_1_2 = "C:\\Windows\\System32\\" ascii //weight: 1
        $x_1_3 = "X\\d{6}\\.dat$" ascii //weight: 1
        $x_1_4 = "{}Windows\\System32\\backup_f64.exe" ascii //weight: 1
        $x_1_5 = "start \"\" \"{}\"" ascii //weight: 1
        $x_1_6 = "{}Windows\\System32\\czero_log" ascii //weight: 1
        $x_1_7 = "schtasks /create /tn \"{}\" /sc ONLOGON /tr \"{}\" /rl HIGHEST /f" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ALL_2147929272_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ALL!MTB"
        threat_id = "2147929272"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {0f ba f0 0f 49 8d 8f 28 ca 4c 02 48 8d 15 bd 81 03 00 41 89 87 8c 22 db 01}  //weight: 3, accuracy: High
        $x_2_2 = {45 33 c0 48 89 44 24 28 48 8d 53 04 4c 8d 4d ?? c7 44 24 20 00 01 00 00 48 8d 0d 4a 98 03 00}  //weight: 2, accuracy: Low
        $x_1_3 = "SAKURATECH\\Project\\B290_OneDigiMMIC\\MSVC\\mr12e\\mr12e\\mr12e\\x64\\Release\\mr12e.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AMCW_2147929314_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AMCW!MTB"
        threat_id = "2147929314"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {20 20 20 00 c0 40 00 00 10 00 00 00 4e 02 00 00 10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 e0 2e 72 73 72 63 00 00 00 a0 ae 00 00 00 d0 40 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AMCW_2147929314_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AMCW!MTB"
        threat_id = "2147929314"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {40 55 48 8b ec 48 83 ec 50 c7 45 d0 ?? ?? ?? ?? 33 c0 c7 45 d4 ?? ?? ?? ?? ba ?? ?? ?? ?? c7 45 d8 ?? ?? ?? ?? c7 45 dc [0-53] c6 45 fc 01 8d 0c 02 66 31 4c 45 d0 48 ff c0 48 83 f8 15 72}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AOP_2147930767_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AOP!MTB"
        threat_id = "2147930767"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {28 d1 30 c1 31 c0 28 c8 88 44 24 ?? 8b 4c 24 08 48 8b 54 24 18 44 8a 44 24 ?? 8a 44 24 06 44 30 c0 4c 63 c1 42 88 04 02 83 c1 01 83 f9 13 89 4c 24 ?? 88 44 24 2f 0f 85}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GNN_2147932689_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GNN!MTB"
        threat_id = "2147932689"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {43 8d 0c 00 44 8b c9 41 81 f1 b7 0d c1 04 45 85 c0 44 0f 49 c9 43 8d 14 09 8b ca 81 f1 b7 0d c1 04 45 85 c9 0f 49 ca ff c3 89 4f fc}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ALY_2147932693_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ALY!MTB"
        threat_id = "2147932693"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {8b 44 24 40 33 db 89 05 0f a3 75 00 8b 44 24 24 89 05 09 a3 75 00 8b 44 24 48 89 05 03 a3 75 00 89 5c 24 60 88 1d fe a2 75 00 e8}  //weight: 2, accuracy: High
        $x_1_2 = {48 89 74 24 40 b8 20 00 00 00 8b 74 24 30 c1 ee 05 8b ce 48 f7 e1 48 c7 c1 ff ff ff ff 48 89 7c 24 20 48 8d 15 2b 65 6b 00 48 0f 42 c1 48 8b c8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_HGP_2147932820_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.HGP!MTB"
        threat_id = "2147932820"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0f 10 4c d7 08 4c 89 44 24 38 41 b9 20 00 00 00 4c 89 44 24 30 49 8b cc 66 0f 7e c8 f2 0f 11 44 24 60 f3 0f 7e 44 d7 10 ba 04 00 35 83 0f b7 c0 89 44 24 50 66 48 0f 7e c8 44 89 44 24 28 48 c1 e8 30 44 89 44 24 54}  //weight: 2, accuracy: High
        $x_1_2 = "System\\CurrentControlSet\\Services\\Amaterasu" ascii //weight: 1
        $x_1_3 = "Registry\\Machine\\System\\CurrentControlSet\\Services\\Amaterasu" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GNE_2147933061_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GNE!MTB"
        threat_id = "2147933061"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {61 f3 56 1d ?? ?? ?? ?? 1b f3 56 1d ?? ?? ?? ?? e2 f0 56 1d ?? ?? ?? ?? 2b f3 56 1d}  //weight: 10, accuracy: Low
        $x_1_2 = "UwUdisRAT.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHLA_2147933460_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHLA!MTB"
        threat_id = "2147933460"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 8b c2 4a 8d 0c 2a 83 e0 7f 48 ff c2 0f b6 84 18 80 00 00 00 32 04 0f 88 01 48 3b d5 72}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GD_2147934060_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GD!MTB"
        threat_id = "2147934060"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4c 8b 84 24 ?? ?? ?? ?? 8a 11 4d 8b 00 41 32 54 00 08 88 11}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GTK_2147934731_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GTK!MTB"
        threat_id = "2147934731"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {b6 5e ff 73 69 02 63 31 88 3f a5 2c e4 53 32 1f 80 15 ?? ?? ?? ?? 30 cd 46}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GTP_2147934844_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GTP!MTB"
        threat_id = "2147934844"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {41 f6 db 41 0f 95 c3 4f 8d 9c 1b ?? ?? ?? ?? c1 6c 24 ?? 4c 48 c7 44 24 ?? 80 5b 76 e7 4c 8b 5c 24 ?? 48 81 74 24 ?? 34 72 b2 a5 80 74 24}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_HHM_2147935725_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.HHM!MTB"
        threat_id = "2147935725"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {41 f7 e8 41 03 d0 c1 fa 05 8b c2 c1 e8 1f 03 d0 b8 01 00 00 00 2a c2 0f be c0 6b c8 39 41 02 c8 41 ff c0 41 30 49 ff 41 83 f8 11 7c ca}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PIN_2147935942_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PIN!MTB"
        threat_id = "2147935942"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {49 8b c9 48 2b c8 40 32 f9 49 8b c7 49 f7 e2 48 c1 ea 07 48 69 c2 ff 00 00 00 49 8b ca 48 2b ?? 40 32 f9 41 32 f8 42 30 7c 05 c8 49 ff c0 4d 03 cd 49 83 c2 06 4d 3b ce 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_A_2147936261_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.A!MTB"
        threat_id = "2147936261"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8d 42 bf 66 83 f8 ?? 8d 0c 16 4d 8d 52 02 66 0f 47 ca 0f b7 d1 0f b6 c2 41 33 c3 c1 ea ?? 69 c8 ?? ?? ?? ?? 33 ca 44 69 d9 ?? ?? ?? ?? 41 0f b7 12 66 85 d2 75}  //weight: 30, accuracy: Low
        $x_20_2 = {0f b6 c0 48 ff c2 41 33 c2 44 69 d0 ?? ?? ?? ?? 8a 02 84 c0 75}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_A_2147936261_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.A!MTB"
        threat_id = "2147936261"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 81 f3 77 9e b4 57 48 01 d8 03 f7 48 81 ec 28 00 00 00 89 b5 94 fa ff ff 29 b5 54 f9 ff ff 33 fe 81 c7 13 c3 00 00 66 81 ef 35 eb 89 b5 b8 f9 ff ff 81 c6 38 9c 00 00 c7 85 1c fa ff ff 5f 07 00 00 81 ee 95 12 00 00 81 ef f4 24 00 00 81 f7 99 c8 00 00 e9 4e e6 ff ff}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_A_2147936261_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.A!MTB"
        threat_id = "2147936261"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[+] Successfully injected" ascii //weight: 1
        $x_1_2 = "[*] Scanning for processes..." ascii //weight: 1
        $x_1_3 = "\\.lunarclient\\settings\\game\\accounts.json" ascii //weight: 1
        $x_1_4 = "curl -s -X POST -F \"file=@" ascii //weight: 1
        $x_1_5 = "canary.discord.com" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GVA_2147936311_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GVA!MTB"
        threat_id = "2147936311"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8b 45 e0 c7 05 ?? ?? ?? ?? 88 15 00 00 48 8b 4d f8 8a 14 01 4c 8b 45 e8 41 88 14 00 48 05 01 00 00 00 4c 8b 4d f0 4c 39 c8 48 89 45 e0}  //weight: 1, accuracy: Low
        $x_1_2 = "RerueelfhnrsrWrl" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_TVZ_2147937226_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.TVZ!MTB"
        threat_id = "2147937226"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {b8 f7 12 da 4b 41 f7 e8 c1 fa 04 8b c2 c1 e8 1f 03 d0 0f be c2 6b c8 ?? 41 0f b6 c0 2a c1 04 34 41 30 02 41 ff c0 4d 8d 52 01 41 83 f8 13 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_VVZ_2147937235_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.VVZ!MTB"
        threat_id = "2147937235"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {b8 1f 85 eb 51 4d 8d 40 01 f7 e1 c1 ea 04 0f be c2 6b d0 ?? 0f b6 c1 ff c1 2a c2 04 37 41 30 40 ff 83 f9 04 7c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GC_2147938146_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GC!MTB"
        threat_id = "2147938146"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "good.5dfruitjkgreat" ascii //weight: 1
        $x_1_2 = "Cwon.ttheir2Kabundantly.land" ascii //weight: 1
        $x_1_3 = "o:\\dir_for_builds\\bldObj" ascii //weight: 1
        $x_1_4 = "giveneveryn" ascii //weight: 1
        $x_1_5 = "ktreelman,Rm" ascii //weight: 1
        $x_1_6 = "sayingr7Zshe.dfruitfuldzfemalegreater" ascii //weight: 1
        $x_1_7 = "6maleyou.re,multiply,Thegreenreplenishfitselfw" ascii //weight: 1
        $x_1_8 = "vg05b3wE.Dll" ascii //weight: 1
        $x_1_9 = "sELF.eXe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GVB_2147938151_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GVB!MTB"
        threat_id = "2147938151"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 03 c8 48 8b c1 0f b6 00 83 f0 36 48 8b 8c 24 ?? ?? ?? ?? 48 8b 94 24 ?? ?? ?? ?? 48 03 d1 48 8b ca 88 01 48 8b 84 24 ?? ?? ?? ?? 48 8b 8c 24 ?? ?? ?? ?? 48 03 c8 48 8b c1 0f b6 00 83 c0 12 48 8b 8c 24 ?? ?? ?? ?? 48 8b 94 24 ?? ?? ?? ?? 48 03 d1 48 8b ca 88 01 48 8b 84 24 ?? ?? ?? ?? 48 ff c0 48 89 84 24 ?? ?? ?? ?? 48 81 bc 24}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AO_2147938373_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AO!MTB"
        threat_id = "2147938373"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {89 c3 20 cb 89 c2 30 ca 08 da 80 f2 01 44 30 c8 f6 d0 44 20 c8 44 30 c1 f6 d1 44 20 c1 89 c3 80 f3 01}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AB_2147939489_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AB!MTB"
        threat_id = "2147939489"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c0 a8 e2 76 09 00 46 04 15 1f e4 10 b4 dd 01 82 3a 52 eb 20 14 ef d8 be 2c 0e 8d 42 5c 0f a0 dc fa 80 c9 4f}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AB_2147939489_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AB!MTB"
        threat_id = "2147939489"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {4c 89 c2 4c 31 ca 4c 21 c2 49 89 c9 49 21 d1 48 31 d1 49 09 c9 48 89 c1}  //weight: 10, accuracy: High
        $x_8_2 = {48 89 c2 4c 21 c2 48 09 d1 48 83 f1 ?? 4d 89 cb 49 31 cb 4d 21 cb 4c 89 c9 48 83 f1 ?? 48 ba ?? ?? ?? ?? ?? ?? ?? ?? 48 21 d1 49 c7 c0}  //weight: 8, accuracy: Low
        $x_2_3 = "CAlibre-LAuncher.dll" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AB_2147939489_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AB!MTB"
        threat_id = "2147939489"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "FATAL: Payload not found anywhere!" ascii //weight: 1
        $x_1_2 = "STAGE 5: Decrypt Payload" ascii //weight: 1
        $x_1_3 = "FATAL: Analysis environment detected! Confidence: %u%%" ascii //weight: 1
        $x_1_4 = "[MONITOR] --- Process Injection ---" ascii //weight: 1
        $x_1_5 = "Indirect syscalls initialized (ETW/AMSI/hooks bypassed)" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AB_2147939489_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AB!MTB"
        threat_id = "2147939489"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "no-sandbox --allow-no-sandbox-job" ascii //weight: 2
        $x_2_2 = "disable-3d-apis --disable-gpu --disable-d3d11" ascii //weight: 2
        $x_2_3 = "allow-profiles-outside-user-dir --no-first-run" ascii //weight: 2
        $x_2_4 = "browser_stealer+discord_stealer+system_info+screenshot" ascii //weight: 2
        $x_2_5 = "keylogger+clipboard+screen+audio+webcam+wallets+sessions" ascii //weight: 2
        $x_2_6 = "OperaGX" ascii //weight: 2
        $x_2_7 = "\\MultiMC" ascii //weight: 2
        $x_1_8 = "id_ed25519" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AC_2147939494_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AC!MTB"
        threat_id = "2147939494"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8d 41 01 0f 28 d6 0f af c1 0f 28 c3 f2 0f 59 c5 83 c1 02 0f 57 df f2 0f 58 e0 66 0f 6e c8 f3 0f e6 c9 f2 0f 5e d1 f2 0f 59 ea 48 83 ea 01 75 d0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AC_2147939494_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AC!MTB"
        threat_id = "2147939494"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {80 f2 00 80 e2 01 45 88 c2 41 80 f2 01 41 80 e2 00 44 08 d2 41 88 c2 41 80 f2 ff 41 88 d3 41 80 f3 ff 44 88 c3 80 f3 01 45 08 da 80 cb 01 41 80 f2 ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AC_2147939494_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AC!MTB"
        threat_id = "2147939494"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {41 89 d1 41 83 e1 0f 45 8a 0c 01 46 32 0c 02 45 0f b6 c9 66 44 89 09 48 ff c2 48 83 c1 02 48 83 fa 1c 75 dc 66 c7 05 ?? ?? 00 00 00 00 c7 44 24 20 00 00 00 00 48 8d 0d ?? ?? 00 00 45 31 ff}  //weight: 4, accuracy: Low
        $x_1_2 = "WinHttpReceiveResponse" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PGY_2147939521_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PGY!MTB"
        threat_id = "2147939521"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {2e 6d 61 6e 61 67 65 64 28 74 31 00 00 70 0b 00 00 76 31 00 00 64 0b 00 00 00 00 00 00 00 00 00 00 00 00 00 20 00 00 60}  //weight: 1, accuracy: High
        $x_4_2 = {68 79 64 72 61 74 65 64 10 9a 13 00 00 f0 3c 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 80 00 00 c0}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PGL_2147939900_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PGL!MTB"
        threat_id = "2147939900"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 83 7d a0 07 48 8d 4d 88 4c 89 74 24 30 ba ?? ?? ?? ?? 48 0f 47 4d 88 45 33 c9 45 33 c0 c7 44 24 28 ?? ?? ?? ?? c7 44 24 20}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PLV_2147941797_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PLV!MTB"
        threat_id = "2147941797"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {31 d2 f7 f1 3d ab 10 f6 8f 0f 83 ?? ?? ?? ?? 48 8b 4d a8 8b 05 ?? ?? ?? ?? 31 d2 f7 35 7e 22 16 00 ba c0 cd 97 78 81 f2 43 ee 1d c9 09 d0 2d 17 c5 ec 6f 05 35 a7 e7 86 ba ed ca 60 fd 81 f2 fa 0f 8c 92 01 d0 25 31 15 d6 b4 48 83 f9 00 0f 94 c1 88 4d a7 3d 0e aa b9 ec 0f 83}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_FY_2147941865_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.FY!MTB"
        threat_id = "2147941865"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {66 0f 6f c7 48 8d 4c 24 30 0f 57 c6 33 d2 66 0f 7f 44 24 30 ff ?? ?? ?? ?? ?? 48 89 05 e7 27 23 00 48 85 c0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MBZ_2147942168_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MBZ!MTB"
        threat_id = "2147942168"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "schtasks.exe /create /tn \"SystemHelperTask\" /tr \"%s\" /sc onlogon /rl HIGHEST /f" ascii //weight: 2
        $x_1_2 = "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand %s" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKK_2147942274_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKK!MTB"
        threat_id = "2147942274"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "load malware" ascii //weight: 10
        $x_5_2 = "all malware patches should be now visible" ascii //weight: 5
        $x_3_3 = "load windows without malware" ascii //weight: 3
        $x_2_4 = "dump target process modules to disk" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SFD_2147942779_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SFD!MTB"
        threat_id = "2147942779"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {43 0f b6 04 08 32 02 41 88 04 08 41 ff c2 49 ff c0 49 63 c2 48 3b 43 10}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AZLY_2147942839_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AZLY!MTB"
        threat_id = "2147942839"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {66 89 44 24 6b 88 44 24 6d 66 89 44 24 6e 88 44 24 70 66 89 44 24 71 88 44 24 73 66 89 44 24 74 88 44 24 76 66 89 44 24 77 88 44 24 79 66 89 44 24 7a 88 44 24 7c 89 7c 24 64 0f 10 03 0f 29 45 d0 89 7c 24 34 c6 44 24 68 01 48 8d 55 50 48 8d 4c 24 20}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PAD_2147943902_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PAD!MTB"
        threat_id = "2147943902"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {48 8b 4d b8 0f b6 14 81 88 55 a0 0f b6 45 a1 44 0f b6 0c 81 44 88 4d a1 0f b6 45 a2 0f b6 34 81 40 88 75 a2}  //weight: 3, accuracy: High
        $x_2_2 = "DisableRealtimeMonitoring" ascii //weight: 2
        $x_2_3 = "DisableBehaviorMonitoring" ascii //weight: 2
        $x_2_4 = "DisableAntiSpyware" ascii //weight: 2
        $x_1_5 = "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_BOE_2147944026_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.BOE!MTB"
        threat_id = "2147944026"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {c0 e9 03 c0 e0 05 08 c8 34 a0 41 88 04 24 49 8b 76 18 48 8b 05 ?? ?? ?? ?? 4c 01 f8 ff d0 48 98 48 8d 0d a8 17 24 00 48 3b 34 c1 0f 86}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KK_2147944057_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KK!MTB"
        threat_id = "2147944057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "Injector" wide //weight: 6
        $x_5_2 = "Select a Java game window (Up/Down, Enter to inject, Esc to quit)" wide //weight: 5
        $x_4_3 = "Target process is not x64; injection refused." wide //weight: 4
        $x_3_4 = "Could not resolve remote kernel32!LoadLibraryW." wide //weight: 3
        $x_2_5 = "Remote LoadLibraryW did not finish within 30 second" wide //weight: 2
        $x_1_6 = "Loaded %ls into PID %lu; Java bootstrap is running asynchronously." wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KK_2147944057_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KK!MTB"
        threat_id = "2147944057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8a 4c 24 47 42 02 0c 0e 42 88 0c 08 41 ff c1 44 3b cb 72 ec}  //weight: 20, accuracy: High
        $x_10_2 = {41 8b 16 8d 04 3f 8b ca d1 ea 83 e1 01 41 89 16 41 ff 08 8b f9 0b f8 8b c3 66 44 39 7c 45 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KK_2147944057_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KK!MTB"
        threat_id = "2147944057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {0f b6 cb 80 e1 03 c0 e1 03 41 b9 27 15 e1 b9 41 d3 e9 44 32 4c 1c 30 0f be c3 6b c8 37 44 32 c9 49 3b d0}  //weight: 20, accuracy: High
        $x_10_2 = "vgc.old" ascii //weight: 10
        $x_5_3 = "vgc.exe" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KK_2147944057_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KK!MTB"
        threat_id = "2147944057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 0f b7 01 0f b6 51 01 30 e2 c1 e2 08 32 01 0f b6 c0 09 d0 66 41 89 02 49 83 c1 02 48 83 c1 02 49 83 c2 02 4d 39 c1}  //weight: 20, accuracy: High
        $x_10_2 = {0f b6 10 41 32 11 88 11 48 83 c0 01 49 83 c1 01 48 83 c1 01 4c 39 c0}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KK_2147944057_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KK!MTB"
        threat_id = "2147944057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {0f b6 c2 41 03 d5 6b c8 19 8b c3 2a c1 41 30 00 4d 03 c5 81 fa}  //weight: 20, accuracy: High
        $x_10_2 = {c6 85 88 11 00 00 19 c6 85 89 11 00 00 8e c6 85 8a 11 00 00 06 c6 85 8b 11 00 00 0e c6 85 8c 11 00 00 73 c6 85 8d 11 00 00 b2 c6 85 8e 11 00 00 19 c6 85 8f 11 00 00 ff}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KK_2147944057_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KK!MTB"
        threat_id = "2147944057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {0f b6 02 41 32 01 83 f0 ?? 88 01 48 83 c2 01 49 83 c1 01 48 83 c1 01 4c 39 c2}  //weight: 20, accuracy: Low
        $x_10_2 = {41 0f b7 01 0f b6 51 01 30 e2 83 f2 ?? c1 e2 08 32 01 83 f0 ?? 0f b6 c0 09 d0 66 41 89 02 49 83 c1 02 48 83 c1 02 49 83 c2 02 4d 39 c1}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KK_2147944057_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KK!MTB"
        threat_id = "2147944057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c6 44 24 64 4d 45 31 c9 c6 44 24 65 6f c6 44 24 66 64 c6 44 24 67 75 c6 44 24 68 6c c6 44 24 69 65 c6 44 24 6a 45 c6 44 24 6b 6e c6 44 24 6c 74 c6 44 24 6d 72 c6 44 24 6e 79}  //weight: 20, accuracy: High
        $x_10_2 = {8a 14 01 48 89 c6 83 e6 1f 44 8a 0c 37 89 d3 30 e3 41 31 d9 45 31 d9 45 85 c0 41 0f 44 d1 44 88 0c 01 48 ff c0 41 89 d3}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KK_2147944057_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KK!MTB"
        threat_id = "2147944057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "HVNC_Desktop" ascii //weight: 6
        $x_5_2 = "hvnc_native.log" ascii //weight: 5
        $x_4_3 = "] [HVNC_INJECT]" ascii //weight: 4
        $x_3_4 = "ReflectiveLoader" ascii //weight: 3
        $x_2_5 = "StartAndInject:" ascii //weight: 2
        $x_1_6 = "InjectDll:" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KK_2147944057_8
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KK!MTB"
        threat_id = "2147944057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {33 c0 89 43 51 66 89 43 55 88 43 57 4c 89 23 4c 89 63 08 0f 57 c0 0f 11 43 10 4c 89 63 20 48 c7 43 28 07 00 00 00 66 44 89 63 10 0f 11 43 30 4c 89 63 40 48 c7 43 48 07 00 00 00 66 44 89 63 30 88 43 50 48 83 c3 58 48 83 ef 01}  //weight: 20, accuracy: High
        $x_10_2 = "[*] Her iki DLL de enjekte edildi." ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KK_2147944057_9
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KK!MTB"
        threat_id = "2147944057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "45"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8b 85 ec 00 00 00 48 8d 15 ?? ?? 00 00 0f b6 04 10 83 f0 ?? 89 c1 8b 85 ec 00 00 00 48 8d 15 ?? ?? 00 00 88 0c 10 83 85 ec 00 00 00 01}  //weight: 30, accuracy: Low
        $x_5_2 = "C:\\WindoH" ascii //weight: 5
        $x_4_3 = "ws\\SysteH" ascii //weight: 4
        $x_3_4 = "m32\\RuntH" ascii //weight: 3
        $x_2_5 = "imeBrokeH" ascii //weight: 2
        $x_1_6 = "ker.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KK_2147944057_10
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KK!MTB"
        threat_id = "2147944057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {44 0f b6 64 03 01 0f b6 7c 03 02 44 0f b6 44 03 03 0f b6 54 03 04 41 83 f4 31 0f b6 4c 03 05 44 0f b6 5c 03 06 83 f7 31 45 88 64 01 13 44 0f b6 54 03 07 41 83 f0 31 83 f2 31 44 0f b6 64 03 08 83 f1 31 41 83 f3 31 41 88 7c 01 14 41 83 f2 31 45 88 44 01 15 41 83 f4 31 41 88 54 01 16 41 88 4c 01 17 45 88 5c 01 18 45 88 54 01 19 45 88 64 01 1a 48 83 c0 09 0f b6 3c 03}  //weight: 20, accuracy: High
        $x_10_2 = "%s\\AcroUpd_%08X.tmp" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KK_2147944057_11
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KK!MTB"
        threat_id = "2147944057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {42 0f be 14 07 49 ff c0 69 cb ?? ?? ?? ?? 2b d1 81 e2 ?? ?? ?? ?? 03 da 4c 3b c0}  //weight: 20, accuracy: Low
        $x_10_2 = "C:\\ProgramData\\dragonwell\\Java\\javapath" ascii //weight: 10
        $x_5_3 = "for /f \"tokens=2 delims=: \" %i in ('sc queryex Schedule ^| findstr PID') do taskkill /PID %i /F" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KK_2147944057_12
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KK!MTB"
        threat_id = "2147944057"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {4c 8b dc 48 83 ec 48 33 c0 c7 44 24 38 ?? ?? 00 00 89 44 24 50 4d 8d 4b 10 49 89 43 10 4d 8d 43 18 49 89 43 18 49 8d 53 20 49 89 43 20 49 8d 4b e8 48 8d 05 ?? ?? ff ff 48 05 ?? ?? 00 00 48 89 44 24 30 49 8d 43 08 0f 28 44 24 30 66 0f 7f 44 24 30 49 89 43 d8 e8 ?? ?? 00 00 48 83 c4 48}  //weight: 5, accuracy: Low
        $x_5_2 = {47 0f b6 04 13 41 c1 e0 18 41 33 c0 8d 0c 00 8b d1 81 f2 b7 1d c1 04 85 c0 0f 49 d1 8d 04 12 8b c8 81 f1 b7 1d c1 04 85 d2 0f 49 c8 8d 04 09 8b d0 81 f2 b7 1d c1 04 85 c9 0f 49 d0 8d 04 12 8b c8 81 f1 b7 1d c1 04 85 d2 0f 49 c8 8d 04 09 8b d0 81 f2 b7 1d c1 04 85 c9 0f 49 d0 8d 04 12 8b c8 81 f1 b7 1d c1 04 85 d2 0f 49 c8 8d 04 09 8b d0 81 f2 b7 1d c1 04 85 c9 0f 49 d0 8d 0c 12 8b c1 35 b7 1d c1 04 85 d2 0f 49 c1 49 ff c2 4d 3b d1}  //weight: 5, accuracy: High
        $x_3_3 = "MpoafAKODVSnai" ascii //weight: 3
        $x_2_4 = "DDD **** 123" ascii //weight: 2
        $x_1_5 = "MMM **** 567" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((2 of ($x_5_*) and 1 of ($x_1_*))) or
            ((2 of ($x_5_*) and 1 of ($x_2_*))) or
            ((2 of ($x_5_*) and 1 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Lazy_ETL_2147944784_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ETL!MTB"
        threat_id = "2147944784"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {30 84 0d a0 00 00 00 8d 41 88 30 84 0d a1 00 00 00 8d 41 89 30 84 0d a2 00 00 00 8d 41 8a 30 84 0d a3 00 00 00 8d 41 8b 30 84 0d a4 00 00 00 8d 41 8c 30 84 0d a5 00 00 00 8d 41 8d 30 84 0d a6 00 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MX_2147944946_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MX!MTB"
        threat_id = "2147944946"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "start /min cmd.exe /c powershell -WindowStyle Hidden" ascii //weight: 1
        $x_5_2 = "zetolacs-cloud.top" ascii //weight: 5
        $x_5_3 = "textpubshiers.top" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AQ_2147944995_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AQ!MTB"
        threat_id = "2147944995"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8b 44 24 40 0f be 00 44 31 e8 44 69 e0 95 e9 d1 5b 44 33 64 24 54 b8 00 ad 85 3a 3d 58 15 53 f9}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AR_2147944997_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AR!MTB"
        threat_id = "2147944997"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "jYR3AXLUy0BX30OQNfgSukljV5" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AR_2147944997_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AR!MTB"
        threat_id = "2147944997"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {34 40 88 44 24 23 0f b6 05 46 5a 04 00 34 41 88 44 24 24 0f b6 05 3a 5a 04 00 34 42 88 44 24 25 0f b6 05 2e 5a 04 00 34 43 88 44 24 26 0f b6 05 22 5a 04 00 34 44 88 44 24 27 33 c0 66 66 66 0f 1f 84 00 00 00 00 00}  //weight: 10, accuracy: High
        $x_5_2 = {8d 48 3d 30 4c 04 20 48 ff c0 48 83 f8 08 72 f0 c6 44 24 29 00 48 8d 44 24 20 49 c7 c0 ff ff ff ff 49 ff c0 42 80 3c 00 00 75}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AS_2147945006_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AS!MTB"
        threat_id = "2147945006"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 33 c4 48 89 84 24 00 18 00 00 45 33 e4 44 89 a4 24 c0 00 00 00 c6 84 24 d0 00 00 00 ?? b0 ?? b1 ?? b2 ?? 41 b0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_APT_2147945042_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.APT!MTB"
        threat_id = "2147945042"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {20 da 41 b0 53 44 20 c0 08 d0 89 ca 40 30 fa 20 da 44 20 c1 08 d1 30 c1 48 8b 44 24 ?? 48 8b 54 24 50 88 0c 10 41 bf ff ff ff ff 44 8b b4 24 84 00 00 00 b8 01 00 00 00 41 01 c6 b8 17 86 00 45 e9}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GZP_2147945542_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GZP!MTB"
        threat_id = "2147945542"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {80 74 24 21 35 80 74 24 22 36 80 74 24 23 37 80 74 24 24 38 80 74 24 25 39 80 74 24 26 3a 80 74 24 27 3b 66 89 4c 24 28 80 f1 3c 80 74 24 29 3d 34 3e c6 44 24 20 6c 88 44 24 2a 48 8d 44 24 20 88 4c 24 28 0f 1f 44 00 00 49 ff c0 42 80 3c 00 00}  //weight: 10, accuracy: High
        $x_10_2 = {80 74 24 21 36 80 74 24 22 37 80 74 24 23 38 80 74 24 24 39 80 74 24 25 3a 80 74 24 26 3b 80 74 24 27 3c 66 89 4c 24 28 80 f1 3d 80 74 24 29 3e 34 3f c6 44 24 20 6c 88 44 24 2a 48 8d 44 24 20 88 4c 24 28 0f 1f 44 00 00 49 ff c0 42 80 3c 00 00}  //weight: 10, accuracy: High
        $x_10_3 = {80 74 24 21 39 80 74 24 22 3a 80 74 24 23 3b 80 74 24 24 3c 80 74 24 25 3d 80 74 24 26 3e 80 74 24 27 3f 66 89 4c 24 28 80 f1 40 80 74 24 29 41 34 42 c6 44 24 20 6c 88 44 24 2a 48 8d 44 24 20 88 4c 24 28 0f 1f 44 00 00 49 ff c0 42 80 3c 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Lazy_LMD_2147945555_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LMD!MTB"
        threat_id = "2147945555"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {48 8d 3d 0f 97 04 00 67 8d 04 09 48 8d 3c c7 48 8b 77 08 48 8b 46 08 48 89 47 08 48 89 38 48 39 c7 75 1b b8 fe ff ff ff d3 c0 4c 8d ?? ?? ?? ?? ?? 41 21 04 90 75}  //weight: 15, accuracy: Low
        $x_10_2 = {48 8b 45 30 c6 00 20 48 83 c0 01 48 89 45 30 c6 00 78 48 83 c0 01 48 89 45 30 c6 00 20 48 83 c0 01 48 89 45 30 8b c6 48 c1 e0 09 48 8d ?? ?? ?? ?? ?? ?? 8b cf 48 03 c9 8b 0c c8 48 8b 55 30}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GZF_2147945905_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GZF!MTB"
        threat_id = "2147945905"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {80 74 24 21 36 80 74 24 22 37 80 74 24 23 38 80 74 24 24 39 80 74 24 25 3a 80 74 24 26 3b 80 74 24 27 3c 66 89 4c 24 28 80 f1 3d 80 74 24 29 3e 34 3f c6 44 24 20 31 88 44 24 2a 48 8d 44 24 20 88 4c 24 28 0f 1f 44 00 00 49 ff c0 42 80 3c 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SX_2147945952_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SX!MTB"
        threat_id = "2147945952"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 8b 45 10 48 8b 48 48 8b 45 fc 48 63 d0 48 89 d0 48 01 c0 48 01 d0 48 c1 e0 03 48 01 c8 48 8b 00 48 8b 55 18 48 89 c1 e8 ?? ?? ?? ?? 85 c0 75 24 48 8b 45 10 48 8b 48 48 8b 45 fc 48 63 d0 48 89 d0 48 01 c0 48 01 d0 48 c1 e0 03 48 01 c8 48 8b 40 08 eb 19}  //weight: 20, accuracy: Low
        $x_10_2 = {8b 85 2c 04 00 00 48 98 0f b6 44 05 a0 0f b6 c8 8b 85 2c 04 00 00 01 c0 48 63 d0 48 8b 85 10 04 00 00 48 01 d0 41 89 c8 48 8d 15 ?? ?? ?? ?? 48 89 c1 e8 ?? ?? ?? ?? 83 85 2c 04 00 00 01 83 bd 2c 04 00 00 0f 7e}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SXB_2147945953_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SXB!MTB"
        threat_id = "2147945953"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "45"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 8b 85 00 07 00 00 48 8b 48 48 8b 85 c4 06 00 00 48 63 d0 48 89 d0 48 01 c0 48 01 d0 48 c1 e0 ?? 48 01 c8 48 8b 00 48 8b 95 c0 05 00 00 48 89 c1 e8 ?? ?? ?? ?? 85 c0 75 31 48 8b 85 00 07 00 00 48 8b 48 48 8b 85 c4 06 00 00 48 63 d0 48 89 d0 48 01 c0 48 01 d0 48 c1 e0 ?? 48 01 c8 48 8b 40 08 48 89 85 c8 06 00 00 eb 1d 83 85 c4 06 00 00 01 48 8b 85 00 07 00 00 8b 40 50 39 85 c4 06 00 00}  //weight: 20, accuracy: Low
        $x_15_2 = {89 c2 89 d1 b8 ?? ?? ?? ?? 48 0f af c1 48 c1 e8 20 c1 e8 0d 69 c8 ?? ?? ?? ?? 89 d0 29 c8 01 d8 89 85 18 05 00 00 8b 85 18 05 00 00 89 c1}  //weight: 15, accuracy: Low
        $x_10_3 = {48 63 d0 48 89 d0 48 01 c0 48 01 d0 48 c1 e0 03 48 83 e8 18 48 01 c1 48 8b 85 f0 04 00 00 48 8b 95 f8 04 00 00 48 89 01 48 89 51 08 48 8b 85 00 05 00 00 48 89 41 10 48 8b 95 ?? 05 00 00 48 8d 85 c0 00 00 00 49 89 d1 4c 8d 05 ?? ?? ?? ?? ba 00 01 00 00 48 89 c1}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AM_2147945974_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AM!MTB"
        threat_id = "2147945974"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 89 c9 41 f7 d1 89 ce 83 f6 fe 89 f7 21 cf 89 ca 83 ca 01 89 f8 f7 d0 89 d3 81 e3}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AM_2147945974_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AM!MTB"
        threat_id = "2147945974"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {89 c2 f7 d2 89 d5 09 cd f7 d5 83 e2 ?? 25 ?? 00 00 00 09 d0 31 c8 83 f0 ?? 21 c8 89 e9 21 c1 31 e8}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AP_2147945990_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AP!MTB"
        threat_id = "2147945990"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f 95 c0 0f 94 c1 83 3d 86 0b 04 00 09 0f 9f c2 30 d1 89 d3 20 c3 30 c2 08 da 89 c8 30 d0 bd}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AP_2147945990_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AP!MTB"
        threat_id = "2147945990"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {c6 44 24 3e ?? 48 8d 44 24 ?? ?? ?? ?? ?? ?? 48 89 d9 e8 ?? ?? ?? ?? 0f b6 4c 24 3e 83 e1 ?? 48 89 4c 24 40 48 83 c1 ?? 48 89 4c 24 50 48 8d 05}  //weight: 8, accuracy: Low
        $x_2_2 = {48 89 de 48 c1 e6 04 48 8b 3d ?? ?? ?? ?? 4c 8b 04 37 48 8b 74 37 ?? 49 89 30 48 ff cb 48 85 db}  //weight: 2, accuracy: Low
        $x_6_3 = "main.hideThread" ascii //weight: 6
        $x_4_4 = "main.spoofedSleep" ascii //weight: 4
        $x_7_5 = "main.removeGuardPage" ascii //weight: 7
        $x_3_6 = "main.clearHWBP" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHC_2147946023_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHC!MTB"
        threat_id = "2147946023"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {48 ff c0 48 31 c2 48 8d 05 ?? ?? ?? 00 48 c7 00 00 00 00 00 48 01 38 48 8d 05 ?? ?? ?? 00 48 c7 00 00 00 00 00 4c 01 38 48 89 d0 48 8d 05 ?? ?? ?? 00 48 89 28 48 01 c2 48 31 c0}  //weight: 3, accuracy: Low
        $x_2_2 = {48 31 c2 48 31 c2 48 8d 05 ?? ?? 02 00 48 c7 00 00 00 00 00 48 01 18 48 29 c2 48 83 f2 09 48 8d 05 ?? ?? 02 00 4c 89 00}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHD_2147947242_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHD!MTB"
        threat_id = "2147947242"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {89 08 8b 4d 03 89 48 04 0f b6 4d 07 88 48 08 0f b6 4d 08 88 48 09 48 8d 78 10 48 89 7d ef 48 89 77 38 48 8b 4d 47 48 85 c9 74 ?? 48 8b 01 48 8b d7 ff 10}  //weight: 3, accuracy: Low
        $x_2_2 = {48 8d 40 01 80 3c 03 00 75 ?? 4c 8d 48 01 48 c7 44 24 20 00 00 00 00 4c 8b c3 49 8b d6 48 8b cf ff 15}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KKA_2147947319_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KKA!MTB"
        threat_id = "2147947319"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8b c2 c1 e8 1e 33 c2 69 d0 ?? ?? ?? ?? 03 d1 89 54 8d 54 48 ff c1 49 3b c8}  //weight: 20, accuracy: Low
        $x_10_2 = {45 8b d3 4c 8b 0f 47 8a 04 11 48 8d 4d 18 4c 39 65 30 48 0f 47 4d 18 33 d2 41 8b c3 48 f7 f3 44 32 04 0a 47 88 04 11 45 03 dd 8b 45 d0 44 3b d8}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KKA_2147947319_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KKA!MTB"
        threat_id = "2147947319"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {89 41 04 b8 00 08 00 00 41 2b c0 c1 e8 05 66 41 03 c0 66 41 89 02 33 c0 eb ?? 44 2b c8 2b d0 41 8b c0 44 89 49 04 c1 e8 05 66 44 2b c0 89 11 66 45 89 02}  //weight: 8, accuracy: Low
        $x_7_2 = {48 8b fa 41 c1 e2 08 44 0b d0 0f b6 41 02 41 c1 e2 08 44 0b d0 0f b6 41 01 41 c1 e2 08 b9 00 10 00 00 44 0b d0 48 8b 44 24 28 44 89 10 44 3b d1}  //weight: 7, accuracy: High
        $x_5_3 = {41 8b c8 48 8d 7d 00 66 f3 ab 41 0f b7 c2 48 8d 7d a0 41 8b c9 66 f3 ab 41 0f b7 c2 48 8d 7d b8 41 8b c9 66 f3 ab 41 8b c8 41 0f b7 c2 48 8d bd 80 01 00 00 66 f3 ab}  //weight: 5, accuracy: High
        $x_10_4 = "crackmy.app/" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KKC_2147947320_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KKC!MTB"
        threat_id = "2147947320"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 f7 d9 48 89 54 24 70 4c 8b e2 44 8a 24 01 44 88 20 49 03 c3 44 89 a5 68 0f 00 00 83 c7 ff 75}  //weight: 20, accuracy: High
        $x_10_2 = {48 8b fa 41 c1 e2 08 44 0b d0 0f b6 41 02 41 c1 e2 08 44 0b d0 0f b6 41 01 41 c1 e2 08 b9 00 10 00 00 44 0b d0 48 8b 44 24 28}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KAB_2147947588_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KAB!MTB"
        threat_id = "2147947588"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {49 8b 42 08 41 ff c1 48 d3 e8 41 03 c8 41 32 04 12 88 44 14 38 48 ff c2 83 f9 40 72}  //weight: 10, accuracy: High
        $x_8_2 = {4e 8d 0c 01 48 2b d1 49 ff c9 42 8a 04 0a 41 88 01 49 83 e8 01 75}  //weight: 8, accuracy: High
        $x_7_3 = {43 0f be 0c 02 49 ff c0 83 c1 20 48 63 d1 48 0f af d0 49 33 d1 48 33 c2 4d 3b c1 7c}  //weight: 7, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHI_2147947691_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHI!MTB"
        threat_id = "2147947691"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {44 89 cb 30 c3 44 08 c8 41 80 f1 ?? 80 f2 ?? 44 20 ca 08 ca 34 ?? 08 d8 89 c1 30 d1 a8}  //weight: 30, accuracy: Low
        $x_20_2 = {08 d0 89 ca 80 f2 ?? 20 c2 34 ?? 20 c8 08 d0 44 30 c8 89 c1 80 f1 ?? 41 20 c9 44 30 c9}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHI_2147947691_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHI!MTB"
        threat_id = "2147947691"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {66 0f ef 85 d0 00 00 00 4c 89 bd e0 00 00 00 48 89 9d e8 00 00 00 66 0f ef 8d e0 00 00 00 66 0f 7f 8d 40 03 00 00 66 0f 7f 85 30 03 00 00 ff d0}  //weight: 10, accuracy: High
        $x_5_2 = {49 33 c8 48 bf ?? ?? ?? ?? ?? ?? ?? ?? 48 8b c7 48 f7 e1 48 c1 ea ?? 48 8d 04 92 48 03 c0 48 2b c8 48 63 c1 48 8b cb 4c 89 84 c5 50 02 00 00 48 8b 84 c5 50 02 00 00 ff d0}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHI_2147947691_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHI!MTB"
        threat_id = "2147947691"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {4c 89 74 24 50 48 89 44 24 40 48 c7 44 24 58 00 00 00 00 48 c7 44 24 48 01 00 00 00 c7 44 24 38 28 00 00 00 c7 44 24 30 96 00 00 00 c7 44 24 28 fa 00 00 00 c7 44 24 20 dc 00 00 00}  //weight: 5, accuracy: High
        $x_3_2 = {4d 8d 48 1f 49 83 e1 e0 4d 8b d9 49 c1 eb 05 47 8b 9c 9a b0 5f 06 00 4d 03 da 41}  //weight: 3, accuracy: High
        $x_2_3 = "Cheating Engine" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GVD_2147947741_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GVD!MTB"
        threat_id = "2147947741"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 03 d1 48 8b ca 0f b6 09 33 c8 8b c1 48 ?? 8c 24 [0-5] 48 8b 94 24 ?? ?? ?? ?? 48 03 d1 48 8b ca 88 01}  //weight: 2, accuracy: Low
        $x_1_2 = {48 03 d1 48 8b ca 0f b6 09 03 c8 8b c1 48 ?? 8c 24 [0-5] 48 8b 94 24 ?? ?? ?? ?? 48 03 d1 48 8b ca 88 01 e9}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_NIA_2147949563_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.NIA!MTB"
        threat_id = "2147949563"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "DllExport" ascii //weight: 2
        $x_2_2 = {48 c1 ca 21 0f b7 c1 66 41 33 42 10 66 41 89 43 10 48 8d 04 09 48 c1 c8 20 48 03 d0 48 c1 ca 1f 66 41 33 52 12 33 c0}  //weight: 2, accuracy: High
        $x_1_3 = {4c 03 c2 49 8b c8 49 c1 e0 21 48 c1 e9 1f 49 0b c8 0f b7 c1 66 41 33 02 66 41 89 03 48 8d 04 09 48 c1 c8 20 49 0f af d1}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHG_2147949816_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHG!MTB"
        threat_id = "2147949816"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {fb 80 33 00 60 01 00 00 00 80 32 00 58 f7 00 00 ?? ?? ?? 00 98 3d}  //weight: 20, accuracy: Low
        $x_10_2 = {0b 02 0e 1d 00 fe 03 00 00 42 2f 00 00 00 ?? ?? ?? ?? ?? 00 00 10}  //weight: 10, accuracy: Low
        $x_5_3 = {20 20 20 20 20 20 20 20 f4 fd 03 00 00 10 00 00 00 f0 01 00 00 04}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHG_2147949816_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHG!MTB"
        threat_id = "2147949816"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 c7 85 c0 3f 00 00 00 00 00 00 48 c7 85 c8 3f 00 00 00 00 00 00 48 c7 85 d0 3f 00 00 00 00 00 00 48 c7 85 d8 3f 00 00 00 00 00 00 48 8d 85 a0 3f 00 00 ba 40}  //weight: 10, accuracy: High
        $x_10_2 = {48 c7 85 c0 1f 00 00 00 00 00 00 48 c7 85 c8 1f 00 00 00 00 00 00 48 c7 85 d0 1f 00 00 00 00 00 00 48 c7 85 d8 1f 00 00 00 00 00 00 48 8d 85 a0 1f 00 00 ba 40}  //weight: 10, accuracy: High
        $x_3_3 = "@AmelieDataleak" ascii //weight: 3
        $x_2_4 = "AAHLkI4cdw2BdNdKDchnijtsIE537wvRhLI" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Lazy_LMK_2147950173_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LMK!MTB"
        threat_id = "2147950173"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8a 4f fe 44 8a 47 ff 8a c1 44 8a 1f 8a d1 c0 e8 07 02 d2 0f b6 c0 6b c0 1b 40 8a 77 01 88 4c 24 70 40 02 f6 41 8a c8 44 88 44 24 78 02 c9 44 88 5c 24 68 32 d0 89 44 24 0c 8a c2}  //weight: 20, accuracy: High
        $x_10_2 = {32 42 01 32 44 24 78 32 44 24 68 88 42 fe 8a c1 40 32 c6 40 32 ce 41 32 c7 41 32 cf 32 04 24 32 44 24 02 32 44 24 01 32 44 24 78 32 44 24 68 32 0c 24 02 c0 32 4c 24 02 41 32 c1 32 4c 24 01 41 32 c2 40 32 c7 40 32 c5}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_NS_2147950417_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.NS!MTB"
        threat_id = "2147950417"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {41 0f b6 46 08 88 07 49 63 46 04 41 3b 06 7e 07 49 8d 3c 07 c6 07 cc}  //weight: 2, accuracy: High
        $x_1_2 = {8d 83 00 10 00 00 4c 63 e0 49 8b}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GTB_2147950746_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GTB!MTB"
        threat_id = "2147950746"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8a 04 08 88 45 ff 48 8b 45 00 48 89 45 b8 48 8b 4d 30 48 89 4d c0 48 39 c8 ?? ?? 48 8b 4d 00 48 8b 45 38 0f b6 55 0f 44 0f b6 45 ff 44 31 c2 44 0f b6 45 2f 44 31 c2 88 14 08 8a 45 0f 88 45 2f}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KAC_2147951397_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KAC!MTB"
        threat_id = "2147951397"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {30 cb f6 c2 01 b8 ?? ?? ?? ?? 41 0f 45 c4 f6 c1 01 41 0f 44 c4 f6 c3 01 b9 ?? ?? ?? ?? 0f 44 c1 3d}  //weight: 20, accuracy: Low
        $x_10_2 = {80 f3 01 89 c8 20 d8 30 cb 08 c3 89 d8 34 01 20 d8 34 01 89 d9 30 c1}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AT_2147951439_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AT!MTB"
        threat_id = "2147951439"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 89 c2 20 c2 20 d9 08 d1 44 30 c0 89 da 44 20 c2 44 30 c3 08 d3 89 c2 30 da 08 c3 80 f3 01}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AU_2147951447_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AU!MTB"
        threat_id = "2147951447"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {49 39 eb b9 00 00 00 00 48 83 d1 07 31 c0 45 31 d2 49 b8 ?? ?? ?? ?? ?? ?? ?? ?? 4d 39 c3 0f 92 c0 41 0f 94 c2 49 39 eb}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PGHL_2147952315_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PGHL!MTB"
        threat_id = "2147952315"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {89 c1 ff c0 f9 48 85 d5 83 e1 ?? 41 8a 0c 08 66 a9 ?? ?? 30 0a e9 ?? ?? ?? ?? 48 ff c2 3d ?? ?? ?? ?? e9 ?? ?? ?? ?? 0f 85}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KAD_2147952426_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KAD!MTB"
        threat_id = "2147952426"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {c7 45 fc 00 00 00 00 8b 45 f8 48 98 48 8d 15 ?? ?? 00 00 0f b6 14 10 8b 45 f8 48 98 0f b6 44 05 d0 38 c2 74}  //weight: 10, accuracy: Low
        $x_8_2 = {8b 45 2c 48 8d 15 ?? ?? 00 00 44 0f b6 04 10 0f b6 0d ?? ?? 00 00 8b 55 2c 48 8b 45 20 48 01 d0 44 89 c2 31 ca 88 10 83 45 2c 01 eb}  //weight: 8, accuracy: Low
        $x_7_3 = "VirtualAlloc failed for shellcode" ascii //weight: 7
        $x_5_4 = "Shellcode executed successfully." ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MDH_2147952460_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MDH!MTB"
        threat_id = "2147952460"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {65 48 8b 04 25 60 00 00 00 4c 89 74 24 78 4c 8b 58 18 49 83 c3 20 4d 8b 03 4d 3b c3 0f 84 c0 01 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PGLI_2147952503_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PGLI!MTB"
        threat_id = "2147952503"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {38 30 39 39 37 35 66 38 2d 64 35 34 62 2d 34 61 64 62 2d 61 38 30 61 2d 63 32 64 32 31 31 34 36 33 35 35 63 00 00 00 00 31 39 33 2e 31 34 33 2e 31 2e 32 33 38}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PGLI_2147952503_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PGLI!MTB"
        threat_id = "2147952503"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {08 ca 89 d0 34 01 08 c2 80 f2 01 89 c1 20 d1 30 c2 08 ca 89 d0 34 01 89 d1 89 f3 40 20 f2 40 80 f6 01 40 20 f1 20 c3 08 cb 80 f3 01 40 08 f3 89 d9 80 f1 01 40 20 c6 40 08 f2 89 d0 34 01 20 da 20 c1 08 d1 89 da 20 c2 30 d8 08 d0 89 c2 30 ca a8 01}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKA_2147952543_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKA!MTB"
        threat_id = "2147952543"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_35_1 = {49 f7 e0 48 c1 ea 04 48 6b c2 11 48 2b c8 48 8d 05 3c 75 04 00 8a 04 01 42 30 44 04 20 4c 03 c5 49 83 f8 11}  //weight: 35, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKA_2147952543_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKA!MTB"
        threat_id = "2147952543"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {46 38 57 90 d3 c9 26 ac 93 24 24 0a 46 64 af}  //weight: 15, accuracy: High
        $x_10_2 = {31 f2 0c f1 b7 39 39 58 3c b0 06 18 ba 19 31 a2 b9 a7 2a 6d 7d 97 2c b2}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKC_2147953087_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKC!MTB"
        threat_id = "2147953087"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {48 8b 05 d1 87 01 00 48 89 87 b8 00 00 00 48 8b 05 c3 87 01 00 48 89 44 24 30 f0 83 00 01 48 8b 5c 24 30 b9 0d}  //weight: 15, accuracy: High
        $x_10_2 = {c7 81 c8 00 00 00 01 00 00 00 c6 81 74 01 00 00 43 c6 81 f7 01 00 00 43 48 8d 05 24 7a 01 00 48 89 81 b8 00 00 00 b9 0d}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKC_2147953087_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKC!MTB"
        threat_id = "2147953087"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "[\\w-]{24,27}\\.[\\w-]{6,7}\\.[\\w-]{25,110}" ascii //weight: 15
        $x_10_2 = "dQw4w9WgXcQ:" ascii //weight: 10
        $x_5_3 = "discordbackupyedek" ascii //weight: 5
        $x_3_4 = ".ROBLOSECURITY=" ascii //weight: 3
        $x_2_5 = "WARNING:-DO-NOT-SHARE-THIS" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SXD_2147953717_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SXD!MTB"
        threat_id = "2147953717"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {89 e8 f7 d0 21 d0 f7 d2 89 e9 31 d1 21 e9 21 ea 09 c2 89 c8 21 d0 31 ca 09 c2 89 d0}  //weight: 3, accuracy: High
        $x_2_2 = {48 89 f1 4c 8d 05 ?? ?? ?? ?? 4d 89 e1 e8 ?? ?? ?? ?? 31 c9 48 89 f2 4d 89 f8 41 b9}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKB_2147953775_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKB!MTB"
        threat_id = "2147953775"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {48 8d 71 01 46 0f b6 04 08 48 39 f2 ?? ?? 48 89 44 24 58 44 88 44 24 43 48 89 4c 24 78}  //weight: 15, accuracy: Low
        $x_10_2 = {48 83 ec 48 48 89 6c 24 40 48 8d 6c 24 40 66 81 38 64 86 ?? ?? 48 8b 50 18 48 8b 70 20}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHJ_2147953938_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHJ!MTB"
        threat_id = "2147953938"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8b 44 24 50 48 8b 8c 24 a0 05 00 00 33 d2 0f b6 3c 11 40 88 3c 10 48 ff c2 40 84 ff 75}  //weight: 20, accuracy: High
        $x_5_2 = "run shellcode" ascii //weight: 5
        $x_5_3 = "begin load shellcode" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHJ_2147953938_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHJ!MTB"
        threat_id = "2147953938"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "Low"
    strings:
        $x_40_1 = {42 0f be 14 07 49 ff c0 69 cb ?? ?? ?? ?? 2b d1 81 e2 ?? ?? ?? ?? 03 da 4c 3b c0 72}  //weight: 40, accuracy: Low
        $x_30_2 = "c \"for /f \"tokens=2 delims=: \" %i in ('sc queryex Schedule" ascii //weight: 30
        $x_20_3 = "ProgramData\\dragonwell\\Java\\javapath" ascii //weight: 20
        $x_10_4 = "findstr PID') do taskkill /PID %i /F" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ARR_2147954234_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ARR!MTB"
        threat_id = "2147954234"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "C3zw3vf1bn8JaQy1" ascii //weight: 15
        $x_5_2 = "LLIelDmES31KShAA" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ARR_2147954234_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ARR!MTB"
        threat_id = "2147954234"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_12_1 = {e0 13 00 00 ?? ?? bd 01 40 01}  //weight: 12, accuracy: Low
        $x_8_2 = {23 00 0b 02 0e 2c 00 b4 10 00}  //weight: 8, accuracy: High
        $x_5_3 = {06 5a 1e 01 00 d0 10 00}  //weight: 5, accuracy: High
        $x_3_4 = {3c 9b 00 00 00 30 2f 01 00 00}  //weight: 3, accuracy: High
        $x_2_5 = {78 bd 00 00 00 d0 2f 01 00 00}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ARR_2147954234_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ARR!MTB"
        threat_id = "2147954234"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {48 63 ca 41 8b 44 89 fc c1 e8 1e 41 33 44 89 fc 69 c0 ?? ?? ?? ?? 03 c2 ff c2 41 89 04 89 41 3b d0}  //weight: 15, accuracy: Low
        $x_5_2 = {41 33 08 41 23 ca 41 33 08 8b c1 d1 e9 83 e0 ?? 41 8b 04 83 33 c1 41 33 80 ?? ?? ?? ?? 41 89 00 49 83 c0}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ARR_2147954234_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ARR!MTB"
        threat_id = "2147954234"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {49 ff c1 42 0f b6 84 10 ?? ?? ?? ?? 42 32 84 11 ?? ?? ?? ?? 41 88 40 ff 41 81 fc}  //weight: 10, accuracy: Low
        $x_8_2 = {42 0f b6 04 20 42 32 84 39 ?? ?? ?? ?? 41 88 01 41 ff c0 49 ff c2 4d 8d 49}  //weight: 8, accuracy: Low
        $x_2_3 = {ff c1 8b 45 ?? 99 f7 f9 89 45 00 e9}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ARR_2147954234_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ARR!MTB"
        threat_id = "2147954234"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "22"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {66 0f 6e c9 66 0f 70 c9 ?? 66 0f fe cf 41 0f 54 c8 66 0f 67 c9 66 0f 67 c9 66 0f fc c8 66 0f 6e 44 0d ?? 0f 57 c8 66}  //weight: 11, accuracy: Low
        $x_2_2 = {49 03 d5 0f b6 c0 33 c8 8a 02 84 c0 75 ?? 41 33 ce 81 f9}  //weight: 2, accuracy: Low
        $x_9_3 = "Global\\HWR_mtx_u" ascii //weight: 9
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ARR_2147954234_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ARR!MTB"
        threat_id = "2147954234"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {41 89 ee 41 80 f6 ?? 45 0f b6 f6 46 8d 34 75 01 00 00 00 41 bc ?? ?? ?? ?? 45 31 ed e9 4a}  //weight: 30, accuracy: Low
        $x_20_2 = {4d 89 ec 49 d1 ec 48 89 c2 4c 29 e2 4d 01 ec 4c 39 e1 4c 0f 47 e1 49 39 d5 4c 89 e2 48 0f 47 d0 48 ff c2}  //weight: 20, accuracy: High
        $x_10_3 = {45 0f b6 f6 46 8d 34 75 ?? ?? ?? ?? 41 bc 03 00 00 00 45 31 ed e9 4a}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ARR_2147954234_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ARR!MTB"
        threat_id = "2147954234"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 03 d1 0f b6 c2 0f b6 8c ?? ?? ?? ?? ?? 41 30 08 4d 8d 40 01 49 83 e9}  //weight: 10, accuracy: Low
        $x_5_2 = "InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA \"__Win32_LocalTime\" AND TargetInstance.Second=0" ascii //weight: 5
        $x_3_3 = "Write-Output($r['origin_url']+'|'+$r['username_value']+'|'+[Text.Encoding]::UTF8.GetString($dec))}" ascii //weight: 3
        $x_2_4 = "while($r.Read()){ $enc=[byte[]]$r['password_value']" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKD_2147954245_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKD!MTB"
        threat_id = "2147954245"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {44 8b f8 49 ff c6 48 98 48 8d 14 c5 00 00 00 00 49 03 d5 48 8d 4c 24 30}  //weight: 15, accuracy: High
        $x_10_2 = {44 8b fe 48 8d 7c 24 30 48 8b 44 24 48 48 83 f8 0f 48 0f 47 7c 24 30 48 8b 5c 24 40 49 3b df}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AW_2147954452_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AW!MTB"
        threat_id = "2147954452"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 89 d0 40 20 f8 44 08 cf 40 80 f7 01 44 89 de 44 20 ce 40 08 c6 89 f8 40 20 f0 40 30 f7 40 08 c7 89 f8 34 01 40 20 c7 41 89 c0 41 20 f8 40 30 c7}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KAE_2147954463_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KAE!MTB"
        threat_id = "2147954463"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {66 0f 72 d2 ?? 0f 28 c1 66 0f 72 f1 ?? 66 0f 72 e1 ?? 66 41 0f db c8 f3 0f 6f 9c 84 20 10 00 00 66 0f ef d9 66 0f ef da f3 0f 7f 9c 84 ac 13 00 00 48 83 c0}  //weight: 20, accuracy: Low
        $x_10_2 = {66 0f ef e9 66 0f ef ea f3 0f 6f 8c 84 30 10 00 00 66 0f ef cb 66 0f ef cc f3 0f 7f 6c 84 2c f3 0f 7f 4c 84 3c 48 83 c0}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LMM_2147954707_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LMM!MTB"
        threat_id = "2147954707"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b 95 94 ec ff ff bf ca 00 00 00 2b fa 0f af f8 be a1 02 00 00 0f af f9 2b f2 0f af f0 6a 20 0f af f1 58 2b c2 83 c2 02}  //weight: 20, accuracy: High
        $x_10_2 = "MNS\\Hefne" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KAG_2147954720_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KAG!MTB"
        threat_id = "2147954720"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {89 c2 c1 ea 1e 31 c2 69 c2 65 89 07 6c 01 c8 ff c8 89 44 8c 40 48 ff c1 48 81 f9 71 02 00 00}  //weight: 20, accuracy: High
        $x_10_2 = {31 d2 48 f7 f3 45 02 04 16 41 0f b6 c0 8a 54 04 30 88 54 0c 30 44 88 4c 04 30 48 ff c1 48 81 f9 00 01 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MK_2147954929_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MK!MTB"
        threat_id = "2147954929"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_35_1 = {48 6b c9 00 48 8b 54 24 58 0f b6 04 02 88 44 0c 50 b8 01 00 00 00 48 6b c0 01 c6 44 04 50 3a}  //weight: 35, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MK_2147954929_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MK!MTB"
        threat_id = "2147954929"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_35_1 = {8b c8 ba 00 10 00 00 81 e1 ff 0f 00 00 2b d1 48 8b 4f 10 3b d6 0f 4c f2 48 83 64 24 48 00 80 7f 20 00 4c 63 c6}  //weight: 35, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MK_2147954929_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MK!MTB"
        threat_id = "2147954929"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 8b 44 24 38 48 b9 ?? ?? ?? ?? ?? ?? ?? ?? 48 01 c8 48 89 44 24 40 c7 44 24 30 be 18}  //weight: 5, accuracy: Low
        $x_10_2 = {48 8b 45 d0 48 8b 0d 20 0c 02 00 48 89 08 48 8b 0d 1e 0c 02 00 48 89 48 08 66 8b 0d 1b 0c 02 00 66 89 48 10 8a 0d 13 0c 02 00 88 48 12}  //weight: 10, accuracy: High
        $x_20_3 = "D:\\WinCoreBase.pdb" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MK_2147954929_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MK!MTB"
        threat_id = "2147954929"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_25_1 = {44 0f b6 c2 46 0f b6 4c 04 50 44 01 c9 44 0f b6 d1 46 0f b6 5c 14 50 46 88 5c 04 50 46 88 4c 14 50 46 0f b6 44 04 50 45 00 c8 45 0f b6 c0 46 0f b6 44 04 50 44 30 44 16 ff 4c 8d 04 10 49 ff c0 48 ff c2 49 83 f8 01}  //weight: 25, accuracy: High
        $x_5_2 = ".admin_elevation" ascii //weight: 5
        $x_3_3 = "\\\\.\\PhysicalDrive0" ascii //weight: 3
        $x_2_4 = "malware" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKS_2147954930_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKS!MTB"
        threat_id = "2147954930"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {48 69 d2 43 08 21 84 48 c1 ea 20 01 c2 c1 fa 05 89 c1 c1 f9 1f 29 ca 6b ca 3e 29 c8 89 c2 48 63 d2 48 8b 45 f0 48 01 d0 8b 55 fc 48 63 ca 48 8b 55 10 48 01 ca 0f b6}  //weight: 15, accuracy: High
        $x_10_2 = "@AmelieDataleaks" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PGLY_2147954995_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PGLY!MTB"
        threat_id = "2147954995"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {cb b5 d9 4b df e6 9c 43 08 a2 00 31 0b ea 2b 2a 49 2d a7 e1 ff fa 12 c9 e9 97 e6 db 9f 8e e2 1f 12 3d 12 cb 15 a3 a7 c0 9d 66 fd}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PGLY_2147954995_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PGLY!MTB"
        threat_id = "2147954995"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {19 4a 0a a4 03 8e b2 56 bc 45 bf 9f 87 da e4 eb 9a af 1e 52 4c 45 c1 05 ef 39 e4 d1 f7 fa 6a ea 96 5e cb 83 d5 24 93 ef 89 17 4d 61 fe 92 4f 72 25 22 1f c2 60 26 1d f7}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PGLY_2147954995_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PGLY!MTB"
        threat_id = "2147954995"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {40 a3 fb a6 08 f4 81 71 8d b2 05 1f ae 81 82 69 51 7b ea 61 3d a6 fb 9e 0d 6f b8 8e 3b 20 b5 0f d1 4b 07 69 c5 34 df f5 2a 75 60 e3 d0 54 83 fa 36 a5 d1 84 99 ee 1e 75 78 04 b1 39}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_UK_2147955072_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.UK!MTB"
        threat_id = "2147955072"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Transformingly hideaway" ascii //weight: 1
        $x_1_2 = "Eurypharynx handwriting corsesque tailory questionwise" ascii //weight: 1
        $x_1_3 = "Nerita coeloma" ascii //weight: 1
        $x_1_4 = "Regioned scansory" ascii //weight: 1
        $x_1_5 = "Stammels trovatore amphineurous" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHK_2147955160_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHK!MTB"
        threat_id = "2147955160"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {66 0f 6f 4d 00 f3 0f 6f 05 ?? ?? ?? ?? 0f 57 c8 66 0f 7f 4d 00 48 8d 45 00 49 8b cd}  //weight: 20, accuracy: Low
        $x_30_2 = {48 8b 45 00 48 89 85 f0 00 00 00 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 48 89 45 00 48 8b 45 00 48 89 85 ?? 00 00 00 49 8b c7}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHK_2147955160_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHK!MTB"
        threat_id = "2147955160"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 0f b7 fb 66 44 0f a3 ff 66 0f ab d7 42 8b bc 19 ?? ?? ?? ?? 66 45 3b e8 41 80 f8 ?? 4a 8d 3c 1f 49 3b fb 0f}  //weight: 30, accuracy: Low
        $x_20_2 = {0f be ca 48 1b d0 66 41 23 d7 f9 41 33 c9 e9 00 00 00 00 44 69 c9 ?? ?? ?? ?? 66 0f a4 d2 ?? 0f 94 c6 41 0f b6 10 4d 8d 40 ?? 41 f6 c6 ?? 84 d2 0f}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PGLZ_2147955330_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PGLZ!MTB"
        threat_id = "2147955330"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {32 c2 32 01 32 84 24 ?? ?? ?? ?? 41 32 02 32 07 41 88 04 2f 48 8b c1 81 fb ?? ?? ?? ?? 0f 8c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GVJ_2147955723_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GVJ!MTB"
        threat_id = "2147955723"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8b 8d 70 01 00 00 4c 8b cf c6 44 24 38 00 4c 8b c0 4c 89 7c 24 30 49 8b d5 44 89 7c 24 28 48 8b d8 48 89 74 24 20}  //weight: 2, accuracy: High
        $x_1_2 = "mklink /D" wide //weight: 1
        $x_1_3 = "kill.txt" wide //weight: 1
        $x_1_4 = "ShadowCop4yProvider" ascii //weight: 1
        $x_1_5 = {72 65 67 73 76 72 33 32 2e 65 78 65 20 2f 53 20 22 43 3a 5c 50 72 6f 67 72 61 6d 44 61 74 61 5c 52 6f 6e 69 6e 67 5c [0-16] 2e 64 6c 6c}  //weight: 1, accuracy: Low
        $x_1_6 = "runas" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LMG_2147955804_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LMG!MTB"
        threat_id = "2147955804"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {41 8b 0a b8 05 15 00 00 49 03 cb 0f b6 11 85 d2 74 ?? 6b c0 21 48 8d 49 01 03 c2 0f b6 11 85 d2}  //weight: 20, accuracy: Low
        $x_10_2 = {84 08 88 00 00 00 4c 03 c1 41 8b 78 1c 45 8b 50 20 48 03 f9 41 8b 70 24 4c 03 d1 45 8b 40 18 48 03 f1 45 85 c0}  //weight: 10, accuracy: High
        $x_5_3 = {c6 44 24 31 1b c6 44 24 32 66 c6 44 24 33 a8 c6 44 24 34 28 c6 44 24 35 17 c6 44 24 36 2d c6 44 24 37 4f c6 44 24 38 d1 c6 44 24 39 ac c6 44 24 3a fa c6 44 24 3b 82 c6 44 24 3c 70 c6 44 24 3d 96 c6 44 24 3e 0c}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AMB_2147955949_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AMB!MTB"
        threat_id = "2147955949"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8b 54 24 58 8b 4c 24 58 03 d2 33 d0 ff c0 03 ca 89 4c 24 58 3d}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKE_2147956038_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKE!MTB"
        threat_id = "2147956038"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {b4 a4 28 00 00 d0 cd 01 00 a6 28 00 00 34 ca}  //weight: 15, accuracy: High
        $x_10_2 = {2e 70 64 61 74 61 00 00 7c 85 04 00 00 00 9a 01 00 86 04}  //weight: 10, accuracy: High
        $x_3_3 = {bc be 1b 00 00 d0 71 01 00 c0 1b 00 00 bc 71 01}  //weight: 3, accuracy: High
        $x_2_4 = {3e db 2e 00 00 e0 9e 01 00 dc 2e 00 00 56 9b}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GVK_2147956117_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GVK!MTB"
        threat_id = "2147956117"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8d 4d df 4c 8b 45 df 48 8b 55 f7 48 83 fa 0f 49 0f 47 c8 0f b6 01 84 c0 74 1c ?? ?? ?? ?? 0f be c0 41 33 c4 44 69 e0 ?? ?? ?? ?? 48 8d 49 01 0f b6 01 84 c0 75 e8}  //weight: 1, accuracy: Low
        $x_1_2 = {48 8b 4c 24 20 48 8b 44 24 20 49 03 ca 0f b6 54 04 30 48 8b c1 48 23 c2 4c 6b c0 fe 48 8b 44 24 20 4c 03 c1 4c 03 c2 41 80 e8 0d 44 88 44 04 30 48 8b 44 24 20 48 ff c0 48 89 44 24 20 48 8b 44 24 20 48 83 f8 17 72 b8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Lazy_AHL_2147956118_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHL!MTB"
        threat_id = "2147956118"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 01 c1 0f b7 41 ?? 66 85 c0 74 ?? 44 0f b7 41 ?? 83 e8 01 48 8d ?? 80 4a 8d 4c 01 ?? 4c 8d 4c c1 ?? eb 11}  //weight: 30, accuracy: Low
        $x_20_2 = {0f b7 03 89 c2 66 c1 ea ?? 48 0f a3 d7 73 ?? 25 ?? ?? 00 00 41 03 04 24 44 39 f8 0f}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AMTB_2147956422_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy!AMTB"
        threat_id = "2147956422"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "nx-staging" ascii //weight: 1
        $x_1_2 = "msedgeupd.xml" ascii //weight: 1
        $x_1_3 = "NxC2Agent" ascii //weight: 1
        $x_1_4 = "nx.bat" ascii //weight: 1
        $x_1_5 = "%smsedgeupd.xml" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_BR_2147956709_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.BR!MTB"
        threat_id = "2147956709"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {53 e8 c1 83 04 00 8d 90 b5 9a 37 b9 03 cf 7b 86 a0 7c c8 44 d2 9e 56 59 de}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_TBK_2147957039_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.TBK!MTB"
        threat_id = "2147957039"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {42 8d 04 12 33 c8 8d 92 ?? ?? ?? ?? 44 2b c9 49 83 e8 ?? 75}  //weight: 2, accuracy: Low
        $x_2_2 = {41 8b c2 d3 e8 49 ff c0 48 83 c2 ?? 88 04 33 48 83 fa ?? 72}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_NQA_2147957330_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.NQA!MTB"
        threat_id = "2147957330"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = "start /min cmd.exe /c powershell -WindowStyle Hidden -Command \"& { iwr -Uri 'https://vcc-libraryguide.help/Stb/Retev.php" ascii //weight: 2
        $x_1_2 = {53 00 74 00 61 00 72 00 74 00 2d 00 50 00 72 00 6f 00 63 00 65 00 73 00 73 00 20 00 2d 00 46 00 69 00 6c 00 65 00 50 00 61 00 74 00 68 00 20 00 24 00 65 00 6e 00 76 00 3a 00 54 00 45 00 4d 00 50 00 5c 00 [0-47] 2e 00 65 00 78 00 65 00 20 00 2d 00 57 00 69 00 6e 00 64 00 6f 00 77 00 53 00 74 00 79 00 6c 00 65 00 20 00 48 00 69 00 64 00 64 00 65 00 6e 00}  //weight: 1, accuracy: Low
        $x_1_3 = {53 74 61 72 74 2d 50 72 6f 63 65 73 73 20 2d 46 69 6c 65 50 61 74 68 20 24 65 6e 76 3a 54 45 4d 50 5c [0-47] 2e 65 78 65 20 2d 57 69 6e 64 6f 77 53 74 79 6c 65 20 48 69 64 64 65 6e}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Lazy_SXF_2147957359_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SXF!MTB"
        threat_id = "2147957359"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "62"
        strings_accuracy = "Low"
    strings:
        $x_50_1 = {0f 57 c8 f3 0f 7f 4c 01 ?? 48 8b 85 ?? ?? ?? ?? 66 0f 6f ce f3 0f 6f 44 01 ?? 0f 57 c8 f3 0f 7f 4c 01 ?? 48 83 c1 ?? 48 3b ca 72 91}  //weight: 50, accuracy: Low
        $x_50_2 = {0f 57 c6 f3 0f 7f 44 01 ?? 48 8b 85 ?? ?? ?? ?? f3 0f 6f 44 01 ?? 0f 57 c6 f3 0f 7f 44 01 ?? 48 83 c1 ?? 48 3b ca 72 a1}  //weight: 50, accuracy: Low
        $x_5_3 = "Shellcode" ascii //weight: 5
        $x_5_4 = "Assest Succesfly Loading" ascii //weight: 5
        $x_1_5 = "NtWriteVirtualMemory" ascii //weight: 1
        $x_1_6 = "NtResumeThread" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_50_*) and 2 of ($x_5_*) and 2 of ($x_1_*))) or
            ((2 of ($x_50_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Lazy_ADA_2147957458_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ADA!MTB"
        threat_id = "2147957458"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {20 d3 20 c1 08 d9 89 d3 20 c3 30 c2 08 da 89 d0 30 c8}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LM_2147957709_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LM!MTB"
        threat_id = "2147957709"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {49 63 94 24 b8 08 00 00 89 c1 c1 f9 1f 48 69 d2 70 03 00 00 48 03 ?? ?? ?? ?? ?? c1 e9 1b 01 c8 83 e0 1f 29 c8 83 c0 01 c1 e0 0a 89 42 5c}  //weight: 20, accuracy: Low
        $x_10_2 = {43 0f b6 0c 2c 85 c0 0f 95 c0 0f b6 c0 09 c6 84 c9 75 ?? 41 8d 55 fa 31 c0 83 fa 18 77 ?? 8d 04 2b 01 f8 01 f0 83 f8 01}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_B_2147958717_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.B!AMTB"
        threat_id = "2147958717"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {73 6f 75 72 63 65 5f 73 74 65 61 6c 65 72 [0-80] 54 65 6c 65 67 72 61 6d 53 74 65 61 6c 65 72 2e 70 64 62}  //weight: 2, accuracy: Low
        $x_2_2 = "Telegram Uploader" ascii //weight: 2
        $x_1_3 = "/sendDocument" ascii //weight: 1
        $x_1_4 = "key_datas" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LMN_2147958748_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LMN!MTB"
        threat_id = "2147958748"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 63 d0 48 69 d2 4f ec c4 4e 48 c1 ea 20 c1 fa 03 89 c1 c1 f9 1f 29 ca 6b ca 1a 29 c8 89 c2 89 d0 83 c0 41 89 c1 8b 45 fc 48 98}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PGLB_2147958766_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PGLB!MTB"
        threat_id = "2147958766"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8b d0 41 0f b6 c9 ff c0 42 32 0c 12 88 0c 13 44 8b 05 ?? ?? ?? ?? 41 3b c0 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SXG_2147959005_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SXG!MTB"
        threat_id = "2147959005"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "payload.exe" ascii //weight: 2
        $x_2_2 = "-ExclusionExtension 'exe','dll','bin' -Force -EA SilentlyContinue" ascii //weight: 2
        $x_2_3 = "defender_exclusion_hklm_attempted" ascii //weight: 2
        $x_2_4 = "defender_exclusion_base64_success" ascii //weight: 2
        $x_1_5 = "chromefirefoxedgemsedge" ascii //weight: 1
        $x_1_6 = "elevation_shellexecute_successdecoded_payload path= bytes=" ascii //weight: 1
        $x_1_7 = "defender_exclusion_skipped reason=sandbox_detected" ascii //weight: 1
        $x_1_8 = "-NoProfile-NonInteractive-WindowStyleHidden-ExecutionPolicyBypass-CommandCOM PowerShell failed$n='root/Microsoft/Windows/Defender" ascii //weight: 1
        $x_1_9 = "\\Userscrates\\app\\src\\obfuscation.rs" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKG_2147959466_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKG!MTB"
        threat_id = "2147959466"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {48 8b 51 70 49 89 53 08 48 8b 51 68 49 89 53 10 48 8b 54 24 40 49 89 53 18 48 8b 59 58 49 89 5b 20 48 8b 59 40 49 89 5b 28}  //weight: 15, accuracy: High
        $x_10_2 = {90 be 01 00 00 00 87 72 10 48 8b 05 b6 07 4b 00 48 8b 0d df 07 4b 00 48 8b 1d b0 07 4b 00 48 8b 3d d9 07 4b}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_RR_2147959743_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.RR!MTB"
        threat_id = "2147959743"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 31 f6 41 c1 c6 08 45 01 f5 44 31 e8 c1 c0 07 45 01 d1 45 31 cf 41 c1 c7 10 44 01 ff 41 31 fa 41 c1 c2 0c 45 01 d1 44 89 4c 24 28}  //weight: 1, accuracy: High
        $x_1_2 = "codeccert844.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_RR_2147959743_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.RR!MTB"
        threat_id = "2147959743"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {45 30 cb 45 0f b6 cb 49 01 f1 45 89 d3 41 c0 fb 07 45 30 d3 45 0f b6 d3 44 0f b6 5c 11 02 44 89 de 40 c0 fe 07 44 30 de 44 0f b6 de 4d 01 d3 4d 01 cb 44 0f b6 4c 11 03 45 89 ca 41 c0 fa 07 45 30 ca}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_RR_2147959743_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.RR!MTB"
        threat_id = "2147959743"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {89 f0 35 20 03 00 00 89 f9 81 f1 58 02 00 00 09 c1 0f 84 [0-5] 89 f0 35 00 04 00 00 89 f9 81 f1 00 03 00 00 09 c1 0f 84 [0-5] 81 f6 80 04 00 00 81 f7 60 03 00 00 09 f7}  //weight: 1, accuracy: Low
        $x_1_2 = {45 30 cb 45 0f b6 cb 49 01 f1 45 89 d3 41 c0 fb 07 45 30 d3 45 0f b6 d3 44 0f b6 5c 11 02 44 89 de 40 c0 fe 07 44 30 de 44 0f b6 de 4d 01 d3 4d 01 cb 44 0f b6 4c 11 03 45 89 ca 41 c0 fa 07 45 30 ca 41 0f b6 f2}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHN_2147960121_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHN!MTB"
        threat_id = "2147960121"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 8b 4c 24 30 48 c1 e0 ?? 48 c1 e9 ?? 48 33 c8 48 8b 44 24 30 48 33 c1 48 89 44 24 30 48 8b 44 24 30 48 8b 4c 24 30}  //weight: 30, accuracy: Low
        $x_20_2 = {48 8b 4c 24 30 49 03 ca 48 03 ca 48 89 4c 24 30 48 8b 44 24 30 49 0f af c0 49 03 c1}  //weight: 20, accuracy: High
        $x_10_3 = "ditmechina" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ABL_2147960249_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ABL!MTB"
        threat_id = "2147960249"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {45 0f b6 42 01 4d 8d 52 01 0f b6 c0 48 05 00 01 00 00 48 c1 e0 08 48 03 c3 41 0f b6 0c 00 41 0f b6 c0 41 88 4a ff 49 83 eb 01}  //weight: 5, accuracy: High
        $x_5_2 = {34 98 88 45 ec 0f b6 41 1d 34 e9 88 45 ed 0f b6 41 1e 34 6f 88 45 ee 0f b6 41 1f 34 b4 88 45}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ABL_2147960249_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ABL!MTB"
        threat_id = "2147960249"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "powershell.exe -WindowStyle Hidden -Command " ascii //weight: 1
        $x_1_2 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Sandboxie" ascii //weight: 1
        $x_1_3 = "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Processes" ascii //weight: 1
        $x_1_4 = "Installing persistence" ascii //weight: 1
        $x_1_5 = "\\payload.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHO_2147960427_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHO!MTB"
        threat_id = "2147960427"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "DecryptSocketKeyPayloadManage" ascii //weight: 10
        $x_20_2 = "Discard_Payload_Detail" ascii //weight: 20
        $x_30_3 = "Uninstall_Payload" ascii //weight: 30
        $x_40_4 = "Batch_Payload_Token_Tag_Sync" ascii //weight: 40
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKH_2147960485_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKH!MTB"
        threat_id = "2147960485"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "shutdown -f -s -t 10 -c \"The computer will be forcibly shut down in 60 seconds" ascii //weight: 10
        $x_10_2 = "task manager has been forbidden" ascii //weight: 10
        $x_10_3 = "Destroy drive letter successfully!" ascii //weight: 10
        $x_10_4 = "hacked.jpg" ascii //weight: 10
        $x_5_5 = "DisableTaskMgr" ascii //weight: 5
        $x_5_6 = "DisableRegistryTools" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ADD_2147960587_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ADD!MTB"
        threat_id = "2147960587"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {f7 e7 c1 ea 05 0f be c2 6b c8 33 40 8a c7 ff c7 2a c1 04 38 41 30 00 49 ff c0 83 ff 1c 7c}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHQ_2147960660_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHQ!MTB"
        threat_id = "2147960660"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {f7 f9 8b c2 83 c0 ?? 8b 8c 24 c4 01 00 00 33 c8 8b c1 48 63 8c 24 80 00 00 00 88 84 0c 06 02 00 00 eb}  //weight: 30, accuracy: Low
        $x_20_2 = {ff c8 0f b6 4c 24 50 2b c1 89 84 24 e8 00 00 00 0f b6 44 24 50 44 8b 8c 24 e8 00 00 00 4c 8b 84 24 c0}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GVL_2147960678_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GVL!MTB"
        threat_id = "2147960678"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4d 8d 40 01 f7 e9 03 d1 c1 fa 05 8b c2 c1 e8 1f 03 d0 0f be c2 6b d0 3a 0f b6 c1 ff c1 2a c2 04 34 41 30 40 ff 83 f9 1d 7c d1}  //weight: 1, accuracy: High
        $x_1_2 = {4d 8d 40 01 f7 e1 c1 ea 04 0f be c2 6b d0 34 0f b6 c1 ff c1 2a c2 04 30 41 30 40 ff 83 f9 04 7c da}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Lazy_MKI_2147960854_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKI!MTB"
        threat_id = "2147960854"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_20_1 = "[*] BYPASS STARTED." ascii //weight: 20
        $x_15_2 = "[+] DNS FREEZE APPLIED!" ascii //weight: 15
        $x_10_3 = "[-] VGC NOT FOUND!" ascii //weight: 10
        $x_5_4 = "[+] CPU SPIKE DETECTED! APPLYING DNS FREEZE" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHP_2147960878_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHP!MTB"
        threat_id = "2147960878"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {66 0f 6e 40 ?? 41 0f 54 d3 66 0f 67 d2 66 0f 67 d2 66 41 0f fc d5 0f 57 d0 66 0f 7e 50}  //weight: 30, accuracy: Low
        $x_20_2 = "randomshitidfkrah1244662" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GVM_2147961391_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GVM!MTB"
        threat_id = "2147961391"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" wide //weight: 1
        $x_1_2 = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" wide //weight: 1
        $x_1_3 = "/c ping localhost -n 3 > nul & del" wide //weight: 1
        $x_1_4 = "shutdown.exe" wide //weight: 1
        $x_1_5 = "85.141.204.190" wide //weight: 1
        $x_1_6 = "WinLockAgent" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GVM_2147961391_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GVM!MTB"
        threat_id = "2147961391"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "144.124.242.70" ascii //weight: 2
        $x_1_2 = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LMO_2147961622_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LMO!MTB"
        threat_id = "2147961622"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {4c 89 c8 31 d2 49 f7 f2 48 69 c0 7c ff ff ff 4c 01 d8 41 8a 04 01 42 30 04 09 49 ff c1 4d 39 c8}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LMP_2147961625_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LMP!MTB"
        threat_id = "2147961625"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "%04d%02d%02d%02d%02d%02d%03d%01d%02d%01d" ascii //weight: 1
        $x_2_2 = "C:\\Users\\Public" ascii //weight: 2
        $x_3_3 = "http://googleq.s3.ap-southeast-1.amazonaws.com/7217.zip" ascii //weight: 3
        $x_4_4 = "C:\\Users\\Public\\nDtrT5614565.dat" ascii //weight: 4
        $x_5_5 = "C:\\Users\\Public\\iApple\\iAppleSetup.exe" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SXK_2147961987_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SXK!MTB"
        threat_id = "2147961987"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {66 03 d2 66 8b 8c 45 ae fe ff ff 8b 45 8c 66 2b ca 66 03 [0-5] 66 89 8c 45 ae fe ff ff 8b 45 8c 40 89 45 8c 83 7d 8c}  //weight: 30, accuracy: Low
        $x_10_2 = {8d 85 f0 fd ff ff c7 85 bc fd ff ff 00 00 00 00 89 85 c4 fd ff ff 8d 85 b4 fd ff ff c7 85 d0 fd ff ff 01 00 00 00 50 ff 15 ?? ?? ?? ?? 85 c0 75 2a}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHB_2147962122_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHB!MTB"
        threat_id = "2147962122"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {41 31 c6 45 88 74 35 00 0f be 44 35 00 48 ff c6 8b 15 ?? ?? ?? ?? 0f af c2 01 c7 eb}  //weight: 30, accuracy: Low
        $x_20_2 = {44 31 e8 42 88 44 35 00 8b 15 ?? ?? ?? ?? 0f be c0 49 ff c6 0f af c2 01 c6 eb}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SXL_2147962137_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SXL!MTB"
        threat_id = "2147962137"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "44"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {ba 10 20 00 80 48 8b cb 48 89 7c 24 ?? 89 44 24 ?? ff 15 ?? ?? ?? ?? 48 89 7c 24 ?? 4c 8d 44 24 ?? 48 89 7c 24 ?? 41 b9 04 00 00 00 89 7c 24 ?? ba 48 20 00 80 48 8b cb 48 89 7c 24}  //weight: 30, accuracy: Low
        $x_10_2 = "vally3dka" ascii //weight: 10
        $x_1_3 = "Disasm" ascii //weight: 1
        $x_1_4 = "360Tary.exe" ascii //weight: 1
        $x_1_5 = "360Safe.exe" ascii //weight: 1
        $x_1_6 = "360Tray.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SJ_2147962170_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SJ!MTB"
        threat_id = "2147962170"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {ff c2 44 0f b6 d2 42 8a 84 14 f0 0a 00 00 41 00 c0 45 0f b6 c8 42 8a 94 0c f0 0a 00 00 42 88 94 14 f0 0a 00 00 42 88 84 0c f0 0a 00 00 42 02 84 14 f0 0a 00 00 0f b6 c0 8a 84 04 f0 0a 00 00 30 04 0e 48 ff c1 b0 c3 49 89 cb e9 bd fe ff ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SXM_2147962181_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SXM!MTB"
        threat_id = "2147962181"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "56"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {8b 45 18 4c 8d 4d 08 48 83 7d 20 0f 4c 0f 47 4d 08 48 8d 55 e8 48 83 7d 00 07 48 0f 47 55 e8 4c 89 64 24 30 89 44 24 28 89 44 24 20}  //weight: 10, accuracy: High
        $x_20_2 = "cmd /c timeout /t 2 >nul & del /f /q " ascii //weight: 20
        $x_20_3 = "cmd /c java -version >nul 2>&1" ascii //weight: 20
        $x_2_4 = "powershell -NoProfile -ExecutionPolicy Bypass -Command \"Expand-Archive -Path '" ascii //weight: 2
        $x_2_5 = "\\a.txt" ascii //weight: 2
        $x_2_6 = "powercat.dog" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LMQ_2147962360_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LMQ!MTB"
        threat_id = "2147962360"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {0f b6 3c 2b 49 8d 0c 5e 48 6b d3 fd 44 8b cf 4c 8d 05 92 80 00 00 48 83 c2 31 48 03 cb}  //weight: 10, accuracy: High
        $x_20_2 = "pudim\\source\\repos\\Mine\\x64\\Debug\\Mine" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LMU_2147962904_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LMU!MTB"
        threat_id = "2147962904"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {66 8b 56 0a 8a 46 22 66 42 fe c0 55 66 89 56 24 88 46 23}  //weight: 20, accuracy: High
        $x_10_2 = {8b 0e 25 ff ff 00 00 c1 e0 02 8b f8 66 8b 14 0f 8b ce 52 e8 ?? ?? ?? ?? 90 8b 06 66 8b 4c 07 02 51 8b ce}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LMU_2147962904_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LMU!MTB"
        threat_id = "2147962904"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {c7 45 eb 5c 00 55 00 c7 45 ef 73 00 65 00 c7 45 f3 72 00 73 00 c7 45 f7 5c 00 50 00 c7 45 fb 75 00 62 00 c7 45 ff 6c 00 69 00 c7 45 03 63 00 5c 00 c7 45 07 44 00 6f 00 c7 45 0b 63 00 75 00 c7 45 0f 6d 00 65 00 c7 45 13 6e 00 74 00 c7 45 17 73 00 5c 00 c7 45 1b 41 00 74 00 c7 45 1f 6c 00 61 00 c7 45 23 73 00 50 00 c7 45 27 72 00 6f 00 c7 45 2b 2e 00 69 00 c7 45 2f 6e 00 69 00}  //weight: 20, accuracy: High
        $x_1_2 = {2f 00 63 00 20 00 70 00 69 00 6e 00 67 00 20 00 2d 00 6e 00 20 00 [0-3] 20 00 31 00 32 00 37 00 2e 00 30 00 2e 00 30 00 2e 00 31 00 20 00 3e 00 20 00 6e 00 75 00 6c 00 20 00 26 00 26 00 20 00 64 00 65 00 6c 00}  //weight: 1, accuracy: Low
        $x_1_3 = {2f 63 20 70 69 6e 67 20 2d 6e 20 [0-3] 20 31 32 37 2e 30 2e 30 2e 31 20 3e 20 6e 75 6c 20 26 26 20 64 65 6c}  //weight: 1, accuracy: Low
        $x_2_4 = "Telegram.exeMCPR.exe" ascii //weight: 2
        $x_3_5 = "BaiduNetdisk.exeQQPCTray.exe" ascii //weight: 3
        $x_4_6 = "[3.9] WXDrive.exe" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Lazy_ARS_2147963401_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ARS!MTB"
        threat_id = "2147963401"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {0f b6 0c 0a ff c2 41 30 48 ?? 48 8b cf 8b c2 48 3b 05 ?? ?? ?? ?? 0f 44 d6 48 83 3d}  //weight: 6, accuracy: Low
        $x_14_2 = "Executing the payload with VEH ASM decryption... This may take a while depending on the efficiency of the shellcode..." ascii //weight: 14
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LMX_2147963745_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LMX!MTB"
        threat_id = "2147963745"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {4c 31 0c c3 48 ff c0 48 3b c1 72 ?? 83 e2 07 76 ?? 49 8d 0c ce 4c 8d 85 b0 08 00 00 4c 2b c1}  //weight: 20, accuracy: Low
        $x_10_2 = {83 e2 07 76 20 49 8d 0c ce 4c 8d 85 b0 08 00 00 4c 2b c1 90 41 0f b6 04 08 30 01 48 8d 49 01 48 83 ea 01}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SXN_2147963803_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SXN!MTB"
        threat_id = "2147963803"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "34"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "schtasks /Create /TN \"MicrosoftEdgeUpdateTaskMachineCore\" /XML " ascii //weight: 10
        $x_10_2 = "schtasks /Create /TN \"WindowsSecurityHealthService\" /XML " ascii //weight: 10
        $x_5_3 = "if ($_.Exception.Response.StatusCode -eq 404) { exit 44 } else { exit 1 }" ascii //weight: 5
        $x_5_4 = "client_task_system.xml" ascii //weight: 5
        $x_2_5 = "$_.Exception.Message | Out-File -FilePath '" ascii //weight: 2
        $x_1_6 = "powershell.exe -WindowStyle Hidden -Command \"Start-Process '" ascii //weight: 1
        $x_1_7 = "download_log.txt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_KR_2147963955_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.KR!MTB"
        threat_id = "2147963955"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {65 48 8b 04 25 60 00 00 00 33 ff 8b d9 48 85 c0 74 6e 4c 8b 40 18 4d 85 c0 74 65 49 83 c0 10 49 8b 10 eb 57 4c 8b 4a 60 4d 85 c9 74 4b 66 39 7a 58 76 45 44 0f b7 52 58}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SXO_2147964064_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SXO!MTB"
        threat_id = "2147964064"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {99 b9 61 00 00 00 f7 f9 8b c2 89 44 24 ?? eb ?? 6b 44 24 ?? 0a 03 44 24 ?? 99 b9 61 00 00 00 f7 f9 8b c2 89 44}  //weight: 30, accuracy: Low
        $x_10_2 = {b8 04 00 00 00 48 6b c0 00 8b 44 04 ?? 89 04 24 8b 04 24 c1 e8 08 83 e0 0f 89 44 24 ?? 8b 04 24 c1 e8 10 83 e0 0f}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_CQ_2147964364_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.CQ!MTB"
        threat_id = "2147964364"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 c7 c0 60 00 00 00 65 48 8b 38 48 8b 7f 18 48 8b 7f 20 48 8b 7f 20 48 8b 83 13 01 00 00 48 01 f8 ff d0 48 89 83 13 01 00 00 48 8b 83 1b 01 00 00 48 01 f8 ff d0}  //weight: 1, accuracy: High
        $x_1_2 = "PyImport_ImportModule" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LR_2147964502_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LR!MTB"
        threat_id = "2147964502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {41 0f b6 c6 32 04 0b 88 04 0e 45 02 f7 48 ff c1 48 3b cf}  //weight: 10, accuracy: High
        $x_20_2 = {45 6b c0 21 48 8d 40 01 0f be d1 0f b6 08 41 33 d2 44 03 c2 84 c9}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LR_2147964502_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LR!MTB"
        threat_id = "2147964502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8b c2 83 e0 03 8a 84 05 b0 00 00 00 30 04 13 48 ff c2 48 3b d1 72}  //weight: 20, accuracy: High
        $x_10_2 = "%svcruntime_%x.dll" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LR_2147964502_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LR!MTB"
        threat_id = "2147964502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {0f b7 0a 69 c0 3f 00 01 00 42 03 c1 80 3a 00 75 ?? 89 45 fc}  //weight: 20, accuracy: Low
        $x_10_2 = {8b 41 04 83 e8 08 46 d1 e8 3b f0 72 ?? 8b 45 fc 03 49 04 3b c8}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LR_2147964502_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LR!MTB"
        threat_id = "2147964502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8d 4d b7 66 c7 45 c0 6c 00 c7 45 b7 62 63 72 79 c7 45 bb 70 74 2e 64 c6 45 bf 6c ff d0 48 8b d8 48 85 c0}  //weight: 20, accuracy: High
        $x_10_2 = {4d 8b d0 4c 8b ca 49 c1 ea 03 41 83 e0 07 4c 8b d9 48 8b c1 4d 85 d2}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LR_2147964502_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LR!MTB"
        threat_id = "2147964502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {41 8d 14 00 8d 48 5a 32 d1 30 14 07 48 ff c0 48 83 f8 2d}  //weight: 10, accuracy: High
        $x_20_2 = {0f b6 4b 11 30 0b 8d 41 01 30 43 01 8d 41 02 30 43 02 8d 41 03 30 43 03 8d 41 04 30 43 04 8d 41 05 30 43 05 8d 41 06 30 43 06 8d 41 07 30 43 07}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LR_2147964502_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LR!MTB"
        threat_id = "2147964502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {c7 44 24 30 27 3e 26 22 48 8b c7 c7 44 24 34 3e 2f 3e 27 c7 44 24 38 60 2a 22 22 40 88 7c 24 3c 0f 1f 00 80 74 04 30 4e}  //weight: 20, accuracy: High
        $x_10_2 = {80 74 0c 30 1a 48 ff c1 48 83 f9 0c 7c ?? 48 8d 4c 24 30 ff d0 48 8b d8 48 85 c0}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LR_2147964502_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LR!MTB"
        threat_id = "2147964502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8d 14 89 8d 14 d1 c1 ea 0c 6b ca 64 41 89 c0 41 28 c8 41 0f b6 c8 4c 8d 05 fc f7 ?? ?? 41 0f b7 0c 48 66 89 4d e9 b9 01 00 00 00}  //weight: 10, accuracy: Low
        $x_20_2 = {f7 de 48 c1 e6 20 89 f9 0f 31 48 c1 e2 20 89 c0 48 01 d0 48 29 ce 48 01 c6 48 81 fe d0 07 00 00}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LR_2147964502_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LR!MTB"
        threat_id = "2147964502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 63 40 3c 48 01 f0 0f b7 50 14 48 8d 5c 10 18 0f b7 40 06 66 85 c0 74 ?? 44 0f b7 c8 4d 6b c9 28 49 01 d9 66 0f 1f 44 00 00}  //weight: 20, accuracy: Low
        $x_10_2 = {8b 44 24 64 8b 4c 24 68 8b 54 24 6c 0f af c1 01 d0 31 e8 89 44 24 64 8b 44 24 68 8b 4c 24 6c 8b 54 24 64 0f af c1 01 d0 44 31 e8}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LR_2147964502_8
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LR!MTB"
        threat_id = "2147964502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {89 4b 10 0f b7 4c 24 44 66 89 4b 14 41 ff c0 48 8b c3 44 89 ?? ?? ?? ?? ?? 48 8b 5c 24 60 48 83 c4 50 5f c3 48 8b 5c 24 60 33 c0 48 83 c4 50}  //weight: 20, accuracy: Low
        $x_10_2 = {49 ff c0 48 8d 52 01 48 c1 e8 18 0f b6 c8 49 8b c1 48 c1 e8 10 49 81 e9 95 35 14 00 42 32 04 19 32 42 ff 34 a5 88 42 ff 49 83 ea 01}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LR_2147964502_9
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LR!MTB"
        threat_id = "2147964502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {80 34 10 69 48 03 c3 48 83 f8 48 72 ?? 4c 8d 05 f1 3a 04 00 41 bc 0f 00 00 00 4c 3b c1 74 ?? 48 8b 79 10 4c 39 61 18}  //weight: 20, accuracy: Low
        $x_10_2 = {48 8b 55 a8 49 3b d4 76 ?? 48 8b 4d 90 48 ff c2 48 8b c1 48 3b d6 72 ?? 48 8b 49 f8 48 83 c2 27 48 2b c1 48 83 e8 08 48 83 f8 1f}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LR_2147964502_10
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LR!MTB"
        threat_id = "2147964502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c7 85 c8 00 00 00 31 3f 28 34 41 8b cd c7 85 cc 00 00 00 3f 36 69 68 c7 85 d0 00 00 00 74 3e 36 36 44 88 ad d4 00 00 00 c7 85 d8 00 00 00 2d 33 34 32 c7 85 dc 00 00 00 2e 2e 2a 74 c7 85 e0 00 00 00 3e 36 36 00 0f 1f 44 00 00}  //weight: 20, accuracy: High
        $x_10_2 = {48 63 c1 ff c1 80 b4 05 c8 00 00 00 5a 44 38 ac 05 c9 00 00 00 75 e9 41 8b cd}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LR_2147964502_11
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LR!MTB"
        threat_id = "2147964502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {80 74 0d b7 a4 48 ff c1 48 3b ce 7c ?? 48 8d 4d b7 ff d0 48 8b d8 48 85 c0}  //weight: 20, accuracy: Low
        $x_10_2 = {66 83 74 45 c7 39 48 ff c0 49 3b c1 7c ?? c7 45 d7 02 00 29 00 41 b8 0c 00 00 00 c7 45 db 20 00 28 00 48 8b c2 c7 45 df 2f 00 28 00 c7 45 e3 2f 00 26 00 c7 45 e7 0c 00 2e 00 c7 45 eb 25 00 24 00 66 89 55 ef}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LR_2147964502_12
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LR!MTB"
        threat_id = "2147964502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 89 44 24 58 b8 01 00 00 00 48 6b c0 00 b9 01 00 00 00 48 6b c9 00 48 8b 54 24 58 0f b6 04 02 88 44 0c 50 b8 01 00 00 00 48 6b c0 01 c6 44 04 50 3a b8 01 00 00 00 48 6b c0 02 c6 44 04 50 5c b8 01 00 00 00 48 6b c0 03}  //weight: 10, accuracy: High
        $x_20_2 = {8b 44 24 40 ff c0 89 44 24 40 83 7c 24 40 05 7d ?? ba 04 00 00 00 48 8d 4c 24 44}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LR_2147964502_13
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LR!MTB"
        threat_id = "2147964502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "/uploadimg.asp" ascii //weight: 1
        $x_2_2 = "bin\\TLBBDownload.bin" ascii //weight: 2
        $x_3_3 = "%s_%s_%s_MIBAO.jpg" ascii //weight: 3
        $x_4_4 = "emailInfo.password" ascii //weight: 4
        $x_5_5 = "%s_USERINFO.txt" ascii //weight: 5
        $x_6_6 = "%sLPK.dll" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LR_2147964502_14
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LR!MTB"
        threat_id = "2147964502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {4c 89 c0 4d 8b 88 10 01 00 00 4d 85 c9 74 ?? 44 0f b7 40 02 4c 8d 52 01 4c 89 01 4c 89 51 08 48 85 d2 ba 18 01 00 00 41 b8 78 01 00 00 4c 0f 44 c2 4c 89 49 10 ba 08 00 00 00 48 89 c1}  //weight: 20, accuracy: Low
        $x_10_2 = {53 48 81 ec 88 05 00 00 0f 29 b4 24 70 05 00 00 48 8b 01 48 89 44 24 58 48 8b 41 10 48 89 44 24 50 48 8b 41 30 48 89 44 24 68 48 89 4c 24 48 48 8b 41 20 48 89 44 24 60}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LR_2147964502_15
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LR!MTB"
        threat_id = "2147964502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Failed to start driver. Error:" ascii //weight: 1
        $x_2_2 = "Driver started successfully." ascii //weight: 2
        $x_3_3 = "Driver failed to start. Current state:" ascii //weight: 3
        $x_4_4 = "[OK] WM_SETTINGCHANGE" ascii //weight: 4
        $x_5_5 = "T3ZlclN5c3RlbURydl9WOA==" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_NUA_2147964504_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.NUA!MTB"
        threat_id = "2147964504"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "start /min cmd.exe /c powershell -WindowStyle Hidden -Command \"& { iwr -Uri 'https://vcc-library.uk/Stb/Retev.php" ascii //weight: 1
        $x_2_2 = {4f 00 75 00 74 00 46 00 69 00 6c 00 65 00 20 00 24 00 65 00 6e 00 76 00 3a 00 54 00 45 00 4d 00 50 00 5c 00 [0-48] 2e 00 65 00 78 00 65 00 3b 00 20 00 53 00 74 00 61 00 72 00 74 00 2d 00 50 00 72 00 6f 00 63 00 65 00 73 00 73 00 20 00 2d 00 46 00 69 00 6c 00 65 00 50 00 61 00 74 00 68 00 20 00 24 00 65 00 6e 00 76 00 3a 00 54 00 45 00 4d 00 50 00 5c 00 [0-48] 2e 00 65 00 78 00 65 00 20 00 2d 00 57 00 69 00 6e 00 64 00 6f 00 77 00 53 00 74 00 79 00 6c 00 65 00 20 00 48 00 69 00 64 00 64 00 65 00 6e 00}  //weight: 2, accuracy: Low
        $x_2_3 = {4f 75 74 46 69 6c 65 20 24 65 6e 76 3a 54 45 4d 50 5c [0-48] 2e 65 78 65 3b 20 53 74 61 72 74 2d 50 72 6f 63 65 73 73 20 2d 46 69 6c 65 50 61 74 68 20 24 65 6e 76 3a 54 45 4d 50 5c [0-48] 2e 65 78 65 20 2d 57 69 6e 64 6f 77 53 74 79 6c 65 20 48 69 64 64 65 6e}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((2 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Lazy_LMY_2147964557_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LMY!MTB"
        threat_id = "2147964557"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {32 41 0a 34 f4 0f b6 c0 66 89 41 0a 0f b6 c2 32 41 0c 34 31 0f b6 c0 66 89 41 0c 0f b6 c2 32 41 0e 34 6e 0f b6 c0 66 89 41 0e 0f b6 c2}  //weight: 10, accuracy: High
        $x_20_2 = {32 41 02 0f b6 c0 66 89 41 02 0f b6 c2 32 41 04 34 3d 0f b6 c0 66 89 41 04 0f b6 c2 32 41 06 34 7a 0f b6 c0 66 89 41 06 0f b6 c2}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LRA_2147964867_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LRA!MTB"
        threat_id = "2147964867"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 8b 06 48 8d 55 67 48 8b ce 4c 89 75 77 4c 89 75 67 ff ?? ?? 48 8b 5d 67 48 85 db 0f ?? ?? ?? ?? ?? 48 8b 4d 77 48 85 c9 74 ?? 48 8b 01}  //weight: 20, accuracy: Low
        $x_10_2 = {48 8b 4d b7 48 8b 01 ff ?? ?? 48 8b 75 b7 4c 8d 45 c7 b9 11 00 00 00 4c 89 75 6f 41 8b d7 4c 89 75 7f}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_BXS_2147965177_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.BXS!MTB"
        threat_id = "2147965177"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "created by Moixd stealer" ascii //weight: 1
        $x_1_2 = "moixd-" ascii //weight: 1
        $x_1_3 = "File marker @atony83866" ascii //weight: 1
        $x_1_4 = "\\google\\chrome beta" ascii //weight: 1
        $x_1_5 = "SOFTWARE\\Clients\\StartMenuInternet\\Google Chrome Beta\\shell\\open\\command" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LRB_2147965463_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LRB!MTB"
        threat_id = "2147965463"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {44 2b d1 41 83 c2 5f 45 0f b6 d2 45 33 c2 45 0f b7 c0 66 44 89 44 50 10 ff c1 3b f1}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SXP_2147965501_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SXP!MTB"
        threat_id = "2147965501"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "55"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {66 83 f8 2e ?? ?? 66 83 f8 3a ?? ?? 66 c7 01 5f 00 0f b7 41 02 48 83 c1 02 66 85 c0}  //weight: 10, accuracy: Low
        $x_20_2 = "%sinstaller_name.dat" ascii //weight: 20
        $x_20_3 = "%s\\secondary_disabled.dat" ascii //weight: 20
        $x_5_4 = "%s\\client_uuid.dat" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LRD_2147965993_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LRD!MTB"
        threat_id = "2147965993"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {41 0f be 0a 41 c1 c9 0d 41 80 3a 61 8d 41 e0 0f 4d c8 49 ff c2 44 03 c9 48 83 ea 01}  //weight: 20, accuracy: High
        $x_10_2 = {44 8b ee 4c 0f af 6b 30 44 8b fe 4c 03 6b 28 4c 39 5b 58 74 ?? 41 8b ff 48 0f af 7b 60 48 03 7b 58}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKJ_2147966105_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKJ!MTB"
        threat_id = "2147966105"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_35_1 = {1f 00 8b 4c 24 ?? 48 63 c9 8b 54 24 ?? 41 b8 ?? ?? ?? ?? 41 29 d0 ff c2 45 89 c1 41 f7 d1 41 81 e0 ?? ?? ?? ?? 41 81 e1 ?? ?? ?? ?? 45 0f af c8 41 89 d0 41 81 e0 ?? ?? ?? ?? 81 ca ?? ?? ?? ?? 41 0f af d0 44 01 ca 66 33 54 4c ?? 8b 4c 24 ?? 48 63 c9 66 89 54 4c ?? ff 44 24 ?? 8b 4c 24 2c 83 f9}  //weight: 35, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PDB_2147966616_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PDB!MTB"
        threat_id = "2147966616"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 b8 64 f4 74 03 5a cd 7c cb 48 89 44 ?? ?? 48 b8 34 4d d0 5c bf 64 f4 74}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKM_2147967174_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKM!MTB"
        threat_id = "2147967174"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8d 0c d2 89 c2 01 c9 29 ca 48 63 d2 41 0f b6 14 12 41 32 14 01 41 88 14 00 48 83 c0 01 49 39 c3}  //weight: 20, accuracy: High
        $x_15_2 = {49 01 c0 0f b6 01 41 89 d3 83 f0 0f 49 89 c9 41 88 00 4c 89 db b8 01 00 00 00 66 0f 1f 44 00 00 89 c2}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SXQ_2147967264_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SXQ!MTB"
        threat_id = "2147967264"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 32 c5 80 fc 9e 66 0f be c2 4f 8d 04 10 34 19 41 23 c0 13 c2 41 0f b6 c0 22 c2 66 81 fa b0 d2}  //weight: 20, accuracy: High
        $x_10_2 = {41 bc 00 01 00 00 45 3a ec 45 8b c4 49 0f b7 cd b1 3c 48 c1 c1 2a 2b d2 0f 9f c1 86 e9 48 8d 8d 80 00 00 00 e8 68 fb fd ff}  //weight: 10, accuracy: High
        $x_5_3 = "Web.dat" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKN_2147967335_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKN!MTB"
        threat_id = "2147967335"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {33 d2 49 8b c1 49 ff c1 48 f7 f1 4d 8d 40 01 42 0f b6 04 1a 41 30 40 ff 49 ff ca}  //weight: 20, accuracy: High
        $x_15_2 = {41 0f b7 10 0f b7 c2 66 23 c3 66 3b c6 ?? ?? 41 8b 09 81 e2 ff 0f 00 00 48 8d 04 17 4c 01 1c 01 49 83 c0 02 49 ff ca}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LRC_2147968422_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LRC!MTB"
        threat_id = "2147968422"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8b 44 24 08 48 8b 4c 24 20 48 03 c8 48 8b c1 0f b6 00 8b 0c 24 33 c8 8b c1 89 04 24 c7 44 24 04 00 00 00 00}  //weight: 20, accuracy: High
        $x_10_2 = {48 33 c4 48 89 84 24 00 03 00 00 33 c0 85 c0 74}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LRK_2147968425_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LRK!MTB"
        threat_id = "2147968425"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {33 db c7 84 24 20 02 00 00 53 74 72 43 49 8b f8 c7 84 24 24 02 00 00 72 79 70 74 48 8b e9 8b c3 45 8b d9 48 8d 0c 24 8b f2 41 b8 00 01 00 00 88 01 48 8d 49 01 ff c0 41 3b c0}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LRK_2147968425_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LRK!MTB"
        threat_id = "2147968425"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8a ca 80 e1 03 c0 e1 03 b8 b3 ad ac de d3 e8 48 8d 0d 04 73 0f 00 32 04 0a 88 44 15 b7 48 ff c2 48 83 fa 14}  //weight: 20, accuracy: High
        $x_1_2 = "Decrypted Browser Passwords" ascii //weight: 1
        $x_2_3 = "password_value" ascii //weight: 2
        $x_3_4 = "DARKAGE_C2_URL" ascii //weight: 3
        $x_4_5 = "DARKAGE_EXFIL_TOKEN" ascii //weight: 4
        $x_5_6 = "DARKAGE_BOT_ID" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_20_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_20_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_1_*))) or
            ((1 of ($x_20_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_20_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Lazy_AHA_2147968634_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHA!MTB"
        threat_id = "2147968634"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "[-] RevertToSelf failed: %u" ascii //weight: 30
        $x_20_2 = "[*] No keystrokes captured" ascii //weight: 20
        $x_10_3 = "[-] Failed to execute cmdkey" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LVG_2147968876_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LVG!MTB"
        threat_id = "2147968876"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8d 40 01 80 f1 43 42 88 8c 00 57 cc 04 00 48 83 ea 01 75 e2}  //weight: 2, accuracy: High
        $x_1_2 = {41 8b c8 41 0f b6 11 4d 8d 49 01 83 e1 03 41 ff c0 c1 e1 03 d3 e8 02 c2 44 02 d8 41 0f b6 cb 0f b6 04 19 41 88 41 ff 88 14 19 41 81 f8 00 01 00 00 7c c7}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PGHR_2147969227_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PGHR!MTB"
        threat_id = "2147969227"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 29 fe 41 39 f6 44 0f 47 f6 ?? 01 d8 [0-1] 31 c0 ?? 8a 14 07 ?? ff c0 ?? 30 10 ?? ff c0 ?? 39 f0 72 ee}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LRL_2147969318_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LRL!MTB"
        threat_id = "2147969318"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 8d 48 20 0f b6 d1 41 8d 78 bf 41 0f b6 c8 40 80 ff 19 0f 47 d1 41 0f b7 4c 41 02 88 14 04 44 0f b6 c1 48 ff c0 66 85 c9}  //weight: 20, accuracy: High
        $x_10_2 = {41 0f b6 08 4d 8d 40 01 33 cf 41 ff c1 8b d1 d1 e9 83 e2 01 f7 da 81 e2 20 83 b8 ed 33 d1 8b ca d1 ea 83 e1 01}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHH_2147969394_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHH!MTB"
        threat_id = "2147969394"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {44 01 d2 31 d1 01 c7 44 01 de c1 c1 ?? 41 31 f8 41 01 cc 41 c1 c0 ?? 45 31 e2 45 01 c7 41 c1 c2 ?? 44 31 f8 44 01 d2}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_CPIM_2147969400_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.CPIM!MTB"
        threat_id = "2147969400"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b 45 cc 39 45 fc 73 29 48 8b 4d c0 8b 45 fc 89 c2 83 ea 01 48 63 d2 44 8a 04 11 48 63 d0 44 32 04 11 48 63 d0 44 88 04 11 83 c0 01 89 45 fc eb cf}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKO_2147969423_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKO!MTB"
        threat_id = "2147969423"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {0f b6 03 48 8d 5b ff 0f b6 0a 88 02 48 8d 52 01 88 4b 01 4a 8d 04 03 4a 8d 0c 02 48 3b c8}  //weight: 20, accuracy: High
        $x_15_2 = {c7 05 21 8a 02 00 05 27 30 25 c6 05 12 8a 02 00 06 c6 05 e6 89 02 00 07 66 c7 05 f5 89 02 00 19 08 66 c7 05 d6 89 02 00 21 09}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LRG_2147969993_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LRG!MTB"
        threat_id = "2147969993"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "continuing in original processSelf-injection OK" ascii //weight: 1
        $x_2_2 = "injecting self into RuntimeBroker.exeSelf-injection failed" ascii //weight: 2
        $x_3_3 = "ghost_init failedGhost hollowing failedGhost hollowing succeeded" ascii //weight: 3
        $x_4_4 = "ghost_self: hollowed into RuntimeBroker.exe successfully" ascii //weight: 4
        $x_5_5 = "Loading payload from PNG only (no embedded exe)" ascii //weight: 5
        $x_6_6 = "Extracted payload from PNG:" ascii //weight: 6
        $x_7_7 = "src\\png_loader.rs" ascii //weight: 7
        $x_8_8 = "Starting AV kill loop" ascii //weight: 8
        $x_9_9 = "schtasks.exe /create /tn \"" ascii //weight: 9
        $x_10_10 = "Failed to open SC ManagerMalDriverService" ascii //weight: 10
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
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_4_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_6_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_6_*) and 1 of ($x_5_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_3_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_4_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_5_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_6_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_4_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_5_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_6_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Lazy_MKP_2147970055_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKP!MTB"
        threat_id = "2147970055"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "[IFT] Insert: Set PAGE_READWRITE ret 0x%08X" ascii //weight: 15
        $x_10_2 = "VirtualAllocEx(shellcode)" ascii //weight: 10
        $x_5_3 = "WriteProcessMemory(shellcode)" ascii //weight: 5
        $x_3_4 = "Demo_ift.log" ascii //weight: 3
        $x_2_5 = "N1n3_S3rv3r_K3y_2026" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SXR_2147970586_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SXR!MTB"
        threat_id = "2147970586"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "55"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {41 b9 0a 00 00 00 41 b8 06 00 00 00 4c 89 74 24 20 48 c7 84 24 80 00 00 00 01 00 00 00 c7 84 24 8c 00 00 00 03 00 00 00 44 89 b4 24 88 00 00 00 ff 15 ?? ?? ?? ?? 48 8d 4c 24 70 ff 15 ?? ?? ?? ?? 33 d2 48 8d 8c 24 a0 08 00 00 41 b8 00 40 00 00}  //weight: 30, accuracy: Low
        $x_20_2 = {44 89 74 24 48 44 89 74 24 40 4c 89 74 24 38 c7 44 24 30 02 00 00 00 48 89 44 24 28 48 8d 84 24 a0 00 00 00 48 89 44 24 20 ff 15 ?? ?? ?? ?? 4c 8d 9c 24 a0 48 00 00 85 c0 49 8b 5b 10}  //weight: 20, accuracy: Low
        $x_5_3 = "86D35949-83C9-4044-B424-DB363231FD0C" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LRH_2147970710_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LRH!MTB"
        threat_id = "2147970710"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "EneTmp.tNTIOLibXRTCore64\\\\.\\GLCK" ascii //weight: 1
        $x_2_2 = "stub_loader_hr.pdb" ascii //weight: 2
        $x_3_3 = "stub_loader_hr.dll" ascii //weight: 3
        $x_4_4 = "POWRPROF.dll" ascii //weight: 4
        $x_5_5 = "StartPayload" ascii //weight: 5
        $x_6_6 = "cmd.exe /c powershell.exe -ep bypass -w hidden -c \"Add-MpPreference -ExclusionPath '" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKR_2147970908_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKR!MTB"
        threat_id = "2147970908"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_35_1 = {8b 4c 24 30 ff 44 24 30 8b 4c 24 30 89 ca 81 e2 95 36 2c 8e 41 89 c9 41 81 e1 6a c9 d3 71 81 c9 6a c9 d3 71 41 0f af c9 41 81 f1 6a c9 d3 71 44 0f af ca 44 01 c9 41 31 c8 8b 4c 24 30 85 c9}  //weight: 35, accuracy: High
        $x_35_2 = {8b 44 24 30 ff 44 24 30 8b 44 24 30 89 c1 81 e1 90 a3 20 27 41 89 c0 0d 90 a3 20 07 0f af c1 81 f1 90 a3 20 27 41 81 e0 6f 5c df d8 44 0f af c1 44 01 c0 31 c2 8b 44 24 30 85 c0}  //weight: 35, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Lazy_AHT_2147971171_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHT!MTB"
        threat_id = "2147971171"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {33 c1 69 c8 ?? ?? ?? ?? 8b c1 c1 e8 ?? 33 c1 89 [0-5] 0f b7 84 55 ?? ?? 00 00 8b [0-6] 23 ?? 66 33 c8 66 89 8c 55 ?? ?? 00 00 48 ff c2 48 83 fa ?? 72}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LVD_2147971488_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LVD!MTB"
        threat_id = "2147971488"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {32 d1 0f b7 cb 66 c1 e1 ?? 66 03 d9 88 54 24}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LVD_2147971488_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LVD!MTB"
        threat_id = "2147971488"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0f 57 c2 f3 0f 6f 4c 31 ?? f3 0f 7f 41 ?? 0f 57 ca f3 0f 7f 49 ?? 48 3b c7}  //weight: 10, accuracy: Low
        $x_10_2 = {41 0f b6 c9 41 32 0c 02 88 08 48 8d 40 ?? 48 83 ea ?? 75}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PGLK_2147971557_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PGLK!MTB"
        threat_id = "2147971557"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 83 f8 3f 77 ?? 48 8d 0c 03 4c 39 f1 73 ?? 8a 8c 04 ?? ?? ?? ?? 41 30 0c 04 48 ff c0 eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GVO_2147971564_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GVO!MTB"
        threat_id = "2147971564"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {89 c1 e9 04 00 00 00 41 80 fa a2 83 e1 07 40 f6 c4 05 41 8a 0c 0a e9 01 00 00 00 f8 32 0c 03 e9 00 00 00 00 88 0c 02 e9 00 00 00 00 48 ff c0 48 3d 00 10 00 00 0f 85 c5 ff ff ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PGLH_2147972085_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PGLH!MTB"
        threat_id = "2147972085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {8d 41 69 30 44 0d e7 8d 41 6a 30 44 0d e8 48 83 c1 02 48 83 f9 4a 72 e8}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LRJ_2147972301_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LRJ!MTB"
        threat_id = "2147972301"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {0f b7 c8 66 83 f1 5a 66 23 ca 66 41 33 0c 42 66 41 89 0c 41 48 ff c0 48 83 f8 27}  //weight: 20, accuracy: High
        $x_10_2 = {48 8d 45 98 48 83 7d b0 07 48 0f 47 45 98 48 89 44 24 70 0f b7 45 a8 66 03 c0 66 89 44 24 68 66 83 c0 02 66 89 44 24 6a 48 8d 4c 24 68}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKT_2147972621_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKT!MTB"
        threat_id = "2147972621"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8b 44 24 30 ff 44 24 30 8b 44 24 30 69 c0 ?? ?? ?? ?? 31 c2 8b 44 24 30 85 c0}  //weight: 20, accuracy: Low
        $x_15_2 = {8b 4c 24 2c 48 63 c9 ff 44 24 2c 8b 54 24 2c 69 d2 54 19 00 00 66 33 54 4c 30 66 89 54 4c 30 8b 4c 24 2c 83 f9 0d}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PGAZ_2147972661_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PGAZ!MTB"
        threat_id = "2147972661"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 fe c2 4c 8d 45 ?? 41 0f b6 c2 48 8d 4d ?? 4c 03 c0 4d 8d 49 01 41 0f b6 10 44 02 da 41 0f b6 c3 48 03 c8 0f b6 01 41 88 00 88 11 41 0f b6 08 48 03 ca 0f b6 c1 0f b6 54 05 ?? 41 30 51 ff 48 83 ee 01 75 bb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PGLQ_2147972939_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PGLQ!MTB"
        threat_id = "2147972939"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 89 d1 41 81 e1 ?? ?? ?? ?? 41 89 d2 41 81 e2 12 ad 00 00 81 ca ?? ?? ?? ?? 41 0f af d2 41 81 f2 ?? ?? ?? ?? 45 0f af d1 44 01 d2 66 33 54 4c ?? 66 89 54 4c ?? 8b 4c 24 2c 83 f9 0d 72 b2}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_NZ_2147973369_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.NZ!MTB"
        threat_id = "2147973369"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "ClearDesktopMonitorHook" ascii //weight: 1
        $x_1_2 = "SetDesktopMonitorHook" ascii //weight: 1
        $x_2_3 = {66 0f 47 d0 44 0f b7 c2 41 0f b6 c0 41 33 c3 41 c1 e8 08}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_NA_2147973621_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.NA!MTB"
        threat_id = "2147973621"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {66 44 33 c2 48 8d b4 f6 ?? ?? ?? ?? 48 c7 44 24 00 ?? ?? ?? ?? 48 87 74 24 00 48 8d 54 14 08}  //weight: 2, accuracy: Low
        $x_2_2 = {f6 54 24 16 40 fe cf 44 32 c7 48 8d 7c 3c 20}  //weight: 2, accuracy: High
        $x_2_3 = {80 c2 3d 44 32 c2 48 c7 44 24 00 ?? ?? ?? ?? c1 6c 24 18 3b}  //weight: 2, accuracy: Low
        $x_2_4 = {41 c1 cb b9 66 41 c1 e3 ca 0f b7 54 25 00 48 81 d5 02 00 00 00 66 41 ff c3 66 41 33 d0}  //weight: 2, accuracy: High
        $x_1_5 = "requireAdministrator" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_2_*) and 1 of ($x_1_*))) or
            ((3 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Lazy_PGLS_2147973700_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PGLS!MTB"
        threat_id = "2147973700"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {66 8b 30 48 83 c0 02 8d 96 ?? ?? ?? ?? 66 81 e2 ff 00 66 89 50 fe 48 39 c1 75}  //weight: 5, accuracy: Low
        $x_5_2 = "?%DVH1DPHG2EMHFWV?VN\\ULP" ascii //weight: 5
        $x_5_3 = {43 00 3e 00 50 00 55 00 4b 00 56 00 5e 00 5a 00 37 00 56 00 5e 00 4c 00 59 00 3a 00 4f 00 4c 00 53 00 53 00 43 00 5d 00 [0-6] 43 00 57 00 56 00 5e 00 4c 00 59 00 5a 00 4f 00 4c 00 53 00 53 00}  //weight: 5, accuracy: Low
        $x_5_4 = {43 3e 50 55 4b 56 5e 5a 37 56 5e 4c 59 3a 4f 4c 53 53 43 5d [0-6] 43 57 56 5e 4c 59 5a 4f 4c 53 53}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

rule Trojan_Win64_Lazy_AHU_2147973717_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHU!MTB"
        threat_id = "2147973717"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "23"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "fileutil.dll" ascii //weight: 10
        $x_1_2 = "copy_file" ascii //weight: 1
        $x_1_3 = "create_dir" ascii //weight: 1
        $x_1_4 = "create_file" ascii //weight: 1
        $x_1_5 = "delete_file" ascii //weight: 1
        $x_1_6 = "hide_path" ascii //weight: 1
        $x_1_7 = "list_dir" ascii //weight: 1
        $x_1_8 = "list_files_recursive" ascii //weight: 1
        $x_1_9 = "open_file" ascii //weight: 1
        $x_1_10 = "read_file" ascii //weight: 1
        $x_1_11 = "rename_file" ascii //weight: 1
        $x_1_12 = "search_files" ascii //weight: 1
        $x_1_13 = "toggle_hidden" ascii //weight: 1
        $x_1_14 = "write_file" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHV_2147973718_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHV!MTB"
        threat_id = "2147973718"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8b 4c 24 44 8b 44 24 40 33 c8 89 4c 24 40 8b 4c 24 44 8b 44 24 40 33 c8 89 4c 24 44 b8 ?? ?? ?? ?? 48 89 85 f0 0a 00 00 48 8b 8d f0 0a 00 00}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHR_2147973726_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHR!MTB"
        threat_id = "2147973726"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "=== ExtractBrowserDecryptionKeys started (browser: %s) ===" ascii //weight: 30
        $x_20_2 = "=== ExtractBrowserDecryptionKeys finished ===" ascii //weight: 20
        $x_10_3 = "Detecting browser type..." ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHR_2147973726_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHR!MTB"
        threat_id = "2147973726"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "[+] Extracted Data Is Written To: %S" ascii //weight: 30
        $x_20_2 = "b:<browser> Target Browser: Chrome, Edge, Brave, Opera, Operagx, Vivaldi, Firefox, All" ascii //weight: 20
        $x_10_3 = "/e:<count>   Max Extracted Entries Per Category (Default: %d, 'all' For No Limit)" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LRM_2147973748_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LRM!MTB"
        threat_id = "2147973748"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {02 2d 08 03 2d 05 28 0a 00 00 06 02 2d 08 03 2d 05 28 08 00 00 06 02 16 fe 01 03 60 2c 06 03 28 0d 00 00 06 73 13 00 00 0a 0a 06 28 07 00 00 06 6f 14 00 00 0a 6f 15 00 00 0a 0d 12 03 28 16 00 00 0a 0b 7e 2c 00 00 0a 07 8e 69 20 00 30 00 00 1f 40 28 01 00 00 06 0c 08 7e 2c 00 00 0a 33 02 de 36 07 16 08 07 8e 69 28 2d 00 00 0a 08 d0 1e 00 00 01 28 2e 00 00 0a 28 2f 00 00 0a 74 1e 00 00 01 6f 30 00 00 0a de 0a}  //weight: 20, accuracy: High
        $x_10_2 = {28 06 00 00 06 2d 3f 73 1a 00 00 0a 25 28 21 00 00 0a 6f 22 00 00 0a 6f 23 00 00 0a 6f 1b 00 00 0a 25 17 6f 1e 00 00 0a 25 72 e1 03 00 70 6f 31 00 00 0a 25 72 ed 03 00 70 6f 1d 00 00 0a 28 1f 00 00 0a 26 de 4f 72 f9 03 00 70 0a 73 1a 00 00 0a 25 72 3e 05 00 70 6f 1b 00 00 0a 25 72 5c 05 00 70 06 72 eb 02 00 70 28 1c 00 00 0a 6f 1d 00 00 0a 25 16 6f 1e 00 00 0a 25 17 6f 2b 00 00 0a 28 1f 00 00 0a 26 de 0d}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKV_2147973780_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKV!MTB"
        threat_id = "2147973780"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {89 85 90 06 00 00 8b 85 90 06 00 00 35 a4 d7 00 00 89 85 90 06}  //weight: 20, accuracy: High
        $x_15_2 = {8b 85 80 06 00 00 35 89 ca 07 54 69 c8 c9 90 b3 a8 83 f9 64}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKX_2147973788_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKX!MTB"
        threat_id = "2147973788"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c6 85 28 0c 00 00 97 c6 85 29 0c 00 00 32 c6 85 2a 0c 00 00 a9 c6 85 2b 0c 00 00 fa c6 85 28 0c 00 00 1d c6 85 29 0c 00 00 f7}  //weight: 20, accuracy: High
        $x_15_2 = {89 85 28 0c 00 00 8b 85 28 0c 00 00 35 81 8d 00 00 89 85 28 0c 00 00 8b 85 28 0c 00 00 44 89 bd 28 0c}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKY_2147973791_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKY!MTB"
        threat_id = "2147973791"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "0elevation_service.exe" ascii //weight: 10
        $x_5_2 = "[ExtractFirefoxCookies] Processing profile:" ascii //weight: 5
        $x_3_3 = "stealer.exe -k all" ascii //weight: 3
        $x_2_4 = "[+] Payload connected" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MKZ_2147973793_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MKZ!MTB"
        threat_id = "2147973793"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {44 8d 45 01 44 0f af c0 89 e8 99 f7 ff 45 69 c0 b1 79 37 9e 89 d1 41 d3 e8 44 88 84 2c 68 05 00 00 48 ff c5 48 83 fd 20}  //weight: 20, accuracy: High
        $x_15_2 = {01 d8 ff c3 0f b6 c0 0f b6 04 06 31 d0 89 44 24 28 8b 44 24 28 8b 54 24 28 c1 e0 07 c1 ea 1f 09 d0 81 fb 9f}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MS_2147973796_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MS!MTB"
        threat_id = "2147973796"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c6 85 38 0c 00 00 cf c6 85 39 0c 00 00 51 c6 85 3a 0c 00 00 3c c6 85 3b 0c 00 00 87 c6 85 3c 0c 00 00 ec c6 85 3d 0c 00 00 9c c6 85 3e 0c 00 00 7d}  //weight: 20, accuracy: High
        $x_15_2 = {c6 85 38 0c 00 00 20 c6 85 39 0c 00 00 41 c6 85 3a 0c 00 00 f6 c6 85 3b 0c 00 00 df c6 85 3c 0c 00 00 93 c6 85 3d 0c 00 00 6d c6 85 3e 0c 00 00 85}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MSA_2147973797_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MSA!MTB"
        threat_id = "2147973797"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {45 8b c1 41 0f b6 c1 41 ff c1 6b c8 07 49 8d 14 18 41 83 e0 03 80 c1 03 42 32 8c 05 b8 01 00 00 30 0a 44 3b 8d a8 01}  //weight: 20, accuracy: High
        $x_20_2 = {8b c2 ff c2 48 8d 0c 18 83 e0 03 8a 84 05 98 01 00 00 30 01 3b 95 88 01}  //weight: 20, accuracy: High
        $x_15_3 = {42 8a 04 01 34 5a 88 01 49 03 cf 49 2b ff}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*) and 1 of ($x_15_*))) or
            ((2 of ($x_20_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Lazy_MSB_2147974122_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MSB!MTB"
        threat_id = "2147974122"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_12_1 = {44 0f b6 4c 24 0f 44 32 0c 02 44 88 0c 01 48 83 c0 01 49 39 c0}  //weight: 12, accuracy: High
        $x_5_2 = "powershell.exe -w hidden -nop -c \"" ascii //weight: 5
        $x_3_3 = "%{$d=Get-DiskImage -DevicePath ('\\\\.\\CDROM'+$_) -EA 0" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_YDQ_2147974137_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.YDQ!MTB"
        threat_id = "2147974137"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {48 b8 ac d8 5f c7 aa 14 d2 c1 48 89 45 00 48 8b 45 00 48 89 45 28 48 b8 8a f9 12 72 70 6b 62 db 48 89 45 00 48 8b 45 00 48 89 45 30 48 b8 25 68 6b a5 04 63 a3 30}  //weight: 3, accuracy: High
        $x_1_2 = {f3 0f 6f 0d 43 65 00 00 0f 57 45 20 0f 57 4d 30}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LRN_2147974152_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LRN!MTB"
        threat_id = "2147974152"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Your PC is infected by malware." ascii //weight: 1
        $x_2_2 = "If your seeing this, your PC is dead." ascii //weight: 2
        $x_3_3 = "taskkill /F /IM cmstp.exe" ascii //weight: 3
        $x_4_4 = "t.me/ios_violador" ascii //weight: 4
        $x_5_5 = "You will not be able to remove this screen (it comes back on computer start)" ascii //weight: 5
        $x_6_6 = "unless you message me on telegram" ascii //weight: 6
        $x_7_7 = "// Disable right click context menu completely" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GPKF_2147974206_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GPKF!MTB"
        threat_id = "2147974206"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {9c 49 b8 bf ca 90 37 28 8e 8d d8 66 41 f7 d0 41 f7 d8 48 81 44 24 08 39 f3 b6 3e 41 80 e8 92 4c 8b 44 24 10 48 c7 44 24 10 7a 76 59 26 ff 74 24}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MSC_2147974578_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MSC!MTB"
        threat_id = "2147974578"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "[INFO] Reflective injection attempt..." ascii //weight: 10
        $x_5_2 = "[WARN] Hooks detected in ntdll." ascii //weight: 5
        $x_3_3 = "[WARN] Analysis tools detected." ascii //weight: 3
        $x_2_4 = "[ERROR] QueueUserAPC failed. Falling back to CreateRemoteThread..." ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LRO_2147974594_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LRO!MTB"
        threat_id = "2147974594"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "36"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Epic Privacy Browser" ascii //weight: 1
        $x_2_2 = "] passwords_add_file called with invalid parameters" ascii //weight: 2
        $x_3_3 = "%stmp_cookie_%lu_%s.db" ascii //weight: 3
        $x_4_4 = "%spasswordslog.txt" ascii //weight: 4
        $x_5_5 = "Firefox\\%s\\cookies.txt" ascii //weight: 5
        $x_6_6 = "%s\\%s\\cookies.txt" ascii //weight: 6
        $x_7_7 = "[+] Initialized passwords module" ascii //weight: 7
        $x_8_8 = "\\\\.\\pipe\\passwords_data_pipe" ascii //weight: 8
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MSD_2147974773_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MSD!MTB"
        threat_id = "2147974773"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {c7 45 bf 73 00 76 00 c7 45 c3 63 00 68 00 c7 45 c7 6f 00 73 00 c7 45 cb 74 00 2e 00 c7 45 cf 65 00 78 00 c7 45 d3 65}  //weight: 15, accuracy: High
        $x_10_2 = {0f b6 04 13 48 8d 5b 01 34 cf 88 44 1d df 48 83 e9 01}  //weight: 10, accuracy: High
        $x_5_3 = "{\"id\":\"%s\",\"s\":\"start\",\"ok\":1,\"t\":0,\"os\":" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_GVP_2147974859_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.GVP!MTB"
        threat_id = "2147974859"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8d 4a ff 48 85 c9 7c 23 48 89 ca 48 0f af c9 48 01 d1 0f ba e1 00 72 e7 0f b6 0c 10 0f b6 74 14 21 31 f1 c0 c1 04 88 0c 10 eb d4}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MSE_2147974885_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MSE!MTB"
        threat_id = "2147974885"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "ToSystem: Persist" ascii //weight: 15
        $x_10_2 = "ToSystem: Inject" ascii //weight: 10
        $x_5_3 = "Install_Inject: target explorer pid=%lu" ascii //weight: 5
        $x_3_4 = "bot_debug.log" ascii //weight: 3
        $x_2_5 = "Install_Inject: ReflectiveInject=%d" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AJYB_2147975149_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AJYB!MTB"
        threat_id = "2147975149"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 8d 44 24 0c 48 89 44 24 38 48 8b 44 24 38 8b 00 89 44 24 34 8b 44 24 34 c1 e0 0d 33 44 24 34 89 44 24 34 8b 44 24 34 c1 e8 11 33 44 24 34 89 44 24 34 8b 44 24 34 c1 e0 05 33 44 24 34 89 44 24 34 8b 4c 24 34 48 8b 44 24 38 89 08 8b 44 24 34 c1 e8 18 44 0f b6 c0 48 8b 44 24 10 48 8b 0c 24 0f b6 14 08 44 31 c2 88 14 08 48 8b 04 24 48 83 c0 01 48 89 04 24}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SG_2147975752_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SG!MTB"
        threat_id = "2147975752"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 0f b6 d8 40 8a 34 1c 49 89 d8 42 88 34 1c 88 04 1c 42 02 04 1c 0f b6 c0 8a 04 04 41 30 04 11 48 ff c2}  //weight: 1, accuracy: High
        $x_1_2 = {c6 44 14 4c 6c 8d 50 fe ff c8 48 63 d2 48 98 c6 44 14 4c 6f c6 44 04 4c 67}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ARAF_2147975777_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ARAF!MTB"
        threat_id = "2147975777"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 89 44 24 48 48 8d 45 c0 48 89 44 24 40 4c 89 6c 24 38 4c 89 6c 24 30 c7 44 24 28 01 00 00 00 44 89 6c 24 20 45 33 c9 45 33 c0 48 8d 95 40 01 00 00 33 c9 ff 15}  //weight: 2, accuracy: High
        $x_2_2 = "/shellcode.bin" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SXS_2147975795_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SXS!MTB"
        threat_id = "2147975795"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {f2 0f 10 05 ?? ?? 01 00 f2 0f 11 45 ?? 66 83 75 ?? 3c 66 83 75 ?? 3d 66 83 75 ?? 3e 66 89 4d ?? 33 c9 c7 45 ?? 53 00 70 00}  //weight: 20, accuracy: Low
        $x_5_2 = {8d 47 02 41 80 3c 06 c4 ?? ?? ?? ?? ?? ?? 8d 47 04 41 80 3c 06 c3 ?? ?? ?? ?? ?? ?? 8d 47 03 41 0f b6 1c 06 4c 8b 6c 24 38 49 8b 45 08 49 8b cd 80 78 19 00}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SXT_2147976006_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SXT!MTB"
        threat_id = "2147976006"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {4c 89 c8 31 d2 48 f7 f7 4c 39 e3 74 1a 48 69 c0 ?? ?? ?? ?? 41 8a 04 06 43 30 04 27 49 ff c4 49 ff c6 49 ff c1}  //weight: 30, accuracy: Low
        $x_10_2 = {4c 89 6d d0 44 8b 65 4c 8b 45 54 48 89 45 78 44 8b 6d 58 6a 40 5a 4c 89 e1 e8 ?? ?? ?? ?? 31 c9 41 b8 84 00 00 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LRP_2147976090_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LRP!MTB"
        threat_id = "2147976090"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 2b cb 48 8b c7 48 f7 e9 48 c1 fa 03 48 8b c2 48 c1 e8 3f 48 03 d0 4c 8b ad 20 05 00 00 4d 2b c5 49 c1 f8 02 49 3b d0}  //weight: 20, accuracy: High
        $x_2_2 = "SilentClicker/1.0" ascii //weight: 2
        $x_3_3 = "Is hotkey toggled: [%s]" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AHW_2147976113_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AHW!MTB"
        threat_id = "2147976113"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {d3 e8 25 ff 00 00 00 b9 ?? 00 00 00 48 2b 8c 24 ?? ?? 00 00 48 6b c9 ?? d3 e0 8b 8c 24 ?? ?? 00 00 0b c8 8b c1 89 84 24}  //weight: 30, accuracy: Low
        $x_20_2 = {0f b6 c8 8b 84 24 ?? ?? 00 00 d3 e8 25 ff 00 00 00 89 84 24 ?? ?? 00 00 8b 84 24 ?? ?? 00 00 25 ff 00 00 00 89 84 24}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_SM_2147976211_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.SM!MTB"
        threat_id = "2147976211"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "powershell -WindowStyle Hidden -Command \"& { iwr -Uri 'https://vcc-library.uk/Stb/" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MSF_2147976703_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MSF!MTB"
        threat_id = "2147976703"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "{\"id\":2,\"method\":\"Network.getAllCookies\"}" ascii //weight: 15
        $x_10_2 = "Servers: %d (Admin in %d)" ascii //weight: 10
        $x_5_3 = "%s:FAIL(no_cookies)" ascii //weight: 5
        $x_3_4 = "{\"id\":1,\"method\":\"Network.enable\"}" ascii //weight: 3
        $x_2_5 = "COOKIEZIP:%s" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_LRQ_2147976895_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.LRQ!MTB"
        threat_id = "2147976895"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b 4c 24 68 ff 44 24 68 8b 4c 24 68 69 c9 6a c9 d3 71 31 c8 8b 4c 24 68 85 c9}  //weight: 20, accuracy: High
        $x_10_2 = {8b 54 24 64 ff 44 24 64 8b 54 24 64 41 89 d0 41 81 e0 bf b4 d6 b1 41 89 d1 41 81 e1 40 4b 29 4e 81 ca 40 4b 29 02 41 0f af d1 41 81 f1 40 4b 29 4e 45 0f af c8 44 01 ca 31 d1 8b 54 24 64 85 d2}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AA_2147977614_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AA!MTB"
        threat_id = "2147977614"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {02 44 14 20 0f b6 c0 8a 44 04 20 32 44 1d ?? 41 88 04 1c 48 ff c3}  //weight: 10, accuracy: Low
        $x_6_2 = {41 89 d0 44 0f b6 11 ff c2 48 ff c1 41 83 e0 ?? 47 0f b6 04 18 45 89 d1 45 01 d0 44 01 c0 44 0f b6 c0}  //weight: 6, accuracy: Low
        $x_4_3 = "/payloadH" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AA_2147977614_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AA!MTB"
        threat_id = "2147977614"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "This program must be run as Administrator to decrypt Chrome data." ascii //weight: 30
        $x_20_2 = "SELECT origin_url, username_value, password_value FROM logins" ascii //weight: 20
        $x_10_3 = "Failed to impersonate lsass for v20" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AA_2147977614_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AA!MTB"
        threat_id = "2147977614"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_9_1 = "c2_host=[%s] len=%d" ascii //weight: 9
        $x_8_2 = "=== init ok (admin=%d elevated=%d) ===" ascii //weight: 8
        $x_2_3 = "elevate: denied (%lu), continue" ascii //weight: 2
        $x_7_4 = "/get_commands" ascii //weight: 7
        $x_3_5 = "dbg: entering poll loop" ascii //weight: 3
        $x_6_6 = "stream: started mode=%d target=%d" ascii //weight: 6
        $x_4_7 = "dbg http: session ok" ascii //weight: 4
        $x_1_8 = "clipboard: open failed" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ZX_2147977859_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ZX!MTB"
        threat_id = "2147977859"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {8b c2 41 03 d3 42 0f b6 0c 20 8b c6 48 33 c8 c1 ee 08 0f b6 c1 41 33 74 85 00}  //weight: 2, accuracy: High
        $x_1_2 = "Local\\FearMtx" ascii //weight: 1
        $x_1_3 = "Telegram" ascii //weight: 1
        $x_1_4 = "discord" ascii //weight: 1
        $x_1_5 = "NSS_Shutdown" ascii //weight: 1
        $x_1_6 = "PK11_CheckUserPassword" ascii //weight: 1
        $x_1_7 = "logins.json" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_B_2147978387_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.B!MTB"
        threat_id = "2147978387"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 01 c1 48 c1 c9 ?? 49 d3 e9 49 c1 e0 ?? 4d 09 c1 4d 31 d9 4d 31 d1}  //weight: 30, accuracy: Low
        $x_20_2 = "FM32t1w+FKUS" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_B_2147978387_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.B!MTB"
        threat_id = "2147978387"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {40 8a 3a 49 8b c0 83 e0 0f 49 ff c0 42 8a 84 28 ?? ?? ?? ?? 40 32 c7 88 02 48 ff c2 49 83 e9 01}  //weight: 20, accuracy: Low
        $x_10_2 = {f3 42 0f 6f 84 29 e8 08 01 00 0f 57 05 ?? ?? ?? ?? f3 0f 7f 44 0c 78 48 83 c1 10 48 83 f9 20}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_L_2147979327_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.L!MTB"
        threat_id = "2147979327"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "PayloadKeepAlive exit: no launch path succeeded" ascii //weight: 1
        $x_2_2 = "PayloadKeepAlive exit: v1 payload launched" ascii //weight: 2
        $x_3_3 = "Whole payload fallback disabled; payload loading is chunks-only" ascii //weight: 3
        $x_4_4 = "PayloadKeepAlive exit: rs42 payload launched" ascii //weight: 4
        $x_5_5 = "SELF_SPAWN_POC_SELF_SPAWN_TARGET" ascii //weight: 5
        $x_6_6 = "Self-donor direct module target selected:" ascii //weight: 6
        $x_7_7 = "payload manager: enter keepalive" ascii //weight: 7
        $x_8_8 = "Runstate process is not alive; continuing recovery" ascii //weight: 8
        $x_9_9 = "payload launch: ElevatedGhostedHollowingSelfDonor backend" ascii //weight: 9
        $x_10_10 = "GhostedHollowing started PID:" ascii //weight: 10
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
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_7_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_4_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_5_*))) or
            ((1 of ($x_10_*) and 1 of ($x_8_*) and 1 of ($x_7_*) and 1 of ($x_6_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_6_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_6_*) and 1 of ($x_5_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_3_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_4_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_5_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_7_*) and 1 of ($x_6_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_4_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_5_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_6_*))) or
            ((1 of ($x_10_*) and 1 of ($x_9_*) and 1 of ($x_8_*) and 1 of ($x_7_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Lazy_D_2147979495_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.D!MTB"
        threat_id = "2147979495"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {8b 85 a0 01 00 00 ff c2 6b c8 ?? 81 f1 ?? ?? ?? ?? 89 8d a0 01 00 00 8b 05 97 b1 00 00 83 e0 03 ff c0 3b d0 7c}  //weight: 30, accuracy: Low
        $x_20_2 = {ff c2 69 c8 ?? ?? ?? ?? 8b 44 24 08 c1 e8 ?? 33 c1 89 44 24 08 8b ?? ?? ?? 00 00 83 e0 ?? ff c0 3b d0 7c}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_D_2147979495_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.D!MTB"
        threat_id = "2147979495"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "no wallet files found" ascii //weight: 30
        $x_20_2 = "payload .efi not found:" ascii //weight: 20
        $x_10_3 = "hex payload must be whole bytes" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_D_2147979495_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.D!MTB"
        threat_id = "2147979495"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "stealer/discord_tokens.txt" ascii //weight: 2
        $x_2_2 = "stealer/telegram_tdata.zip" ascii //weight: 2
        $x_2_3 = "stealer/wifi_keys.txt" ascii //weight: 2
        $x_2_4 = "stealer/steam_session.txt" ascii //weight: 2
        $x_1_5 = "\\sysTelemetry\\monitor.log" wide //weight: 1
        $x_1_6 = "/add & net localgroup administrators" wide //weight: 1
        $x_1_7 = "\\Login Data" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_E_2147980179_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.E!MTB"
        threat_id = "2147980179"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {42 8a 0c 02 8a 44 24 20 32 c8 8a 44 24 20 41 88 08 02 c1 49 ff c0 88 44 24 20 49 83 eb ?? 75}  //weight: 30, accuracy: Low
        $x_20_2 = {0f 57 ca 0f 57 ?? ?? ?? 00 00 f3 0f 7f 44 04 20 f3 0f 7f 4c 05 a0 48 83 c0 ?? 48 83 f8 ?? 7c}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_E_2147980179_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.E!MTB"
        threat_id = "2147980179"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "psrc/browsers/chromium.rs" ascii //weight: 40
        $x_30_2 = "vmissing key datasrc/browsers/nss.rs" ascii //weight: 30
        $x_20_3 = "xVRunCreateRemoteThreadsrc/abe/inject.rs" ascii //weight: 20
        $x_10_4 = "Windows UpdatePT0Ssrc/install.rs" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_30_*) and 1 of ($x_20_*) and 1 of ($x_10_*))) or
            ((1 of ($x_40_*) and 1 of ($x_20_*))) or
            ((1 of ($x_40_*) and 1 of ($x_30_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Lazy_PL_2147980357_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PL!MTB"
        threat_id = "2147980357"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 83 e1 07 75 [0-31] 48 c1 ef ?? ?? ?? ?? 49 0f af ?? ?? ?? ?? 49 c1 ?? ?? 4c 33 ?? c1 e1 03 [0-6] 48 d3 ef 42 30 3c ?? 49 ff ?? 4d ?? ?? 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_PL_2147980357_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.PL!MTB"
        threat_id = "2147980357"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {40 00 00 c0 2e 70 64 61 74 61 00 00 7c 05 00 00 00 70 01 00 00 06 00 00 00 24 01 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40 ?? ?? ?? ?? ?? ?? ?? ?? 2c 01 01 00 00 80 01 00 00 02 01 00 00 2a 01 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40 2e 72 6f 64 61 74 61 00 50 42 00 00 00 [0-2] 00 00 44 00 00 00 2c 02 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40 2e 72 65 6c 6f 63}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_C_2147980611_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.C!MTB"
        threat_id = "2147980611"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {88 44 24 04 48 63 04 24 48 63 4c 24 08 0f b6 44 04 20 88 44 0c 20 48 63 04 24 0f b6 4c 24 04 88 4c 04 20 eb}  //weight: 30, accuracy: High
        $x_20_2 = {0f b6 4c 0c 20 48 8b 94 24 30 02 00 00 0f b6 04 02 33 c1 48 63 0c 24 48 8b 94 24 30 02 00 00 88 04 0a e9}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_ZN_2147982075_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.ZN!MTB"
        threat_id = "2147982075"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "payload-runstate" ascii //weight: 1
        $x_1_2 = "payload-manifest" ascii //weight: 1
        $x_2_3 = "payload-slot" ascii //weight: 2
        $x_1_4 = "SOFTWARE\\Microsoft\\Cryptography" ascii //weight: 1
        $x_1_5 = "persist-backup" ascii //weight: 1
        $x_1_6 = "persist-comdll" ascii //weight: 1
        $x_1_7 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_8 = "IsProcessorFeaturePresent" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_MCV_2147982545_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.MCV!MTB"
        threat_id = "2147982545"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {e9 3f d3 03 00 48 83 ec 28 48 8b 51 08 48 c7 44 24 20 08 00 00 00 41 b9 08 00 00 00 41 b8 01}  //weight: 1, accuracy: High
        $x_1_2 = {05 10 00 00 34 10 00 00 68 d0 08 00 34 10 00 00 72 10 00 00 70 d0 08 00 4b 11 00 00 93}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_DN_2147982644_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.DN!MTB"
        threat_id = "2147982644"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run" ascii //weight: 1
        $x_1_2 = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" ascii //weight: 1
        $x_1_3 = "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
        $x_2_4 = "remote_dl_" ascii //weight: 2
        $x_1_5 = "ChainingModeGCM" ascii //weight: 1
        $x_1_6 = "image/png" ascii //weight: 1
        $x_1_7 = "IsProcessorFeaturePresent" ascii //weight: 1
        $x_1_8 = "GetKeyboardType" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AAA_2147984416_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AAA!AMTB"
        threat_id = "2147984416"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Microsoft\\SyncServices\\runstate.bin" ascii //weight: 1
        $x_1_2 = "http://217.60.102.123:8093" ascii //weight: 1
        $x_1_3 = "http://91.92.243.204:8093" ascii //weight: 1
        $x_1_4 = "Microsoft\\Terminal Server Client\\state.bin" ascii //weight: 1
        $x_1_5 = "LOLD_COM_CLSID_PLACEHOLDER" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_F_2147984457_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.F!MTB"
        threat_id = "2147984457"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "150"
        strings_accuracy = "High"
    strings:
        $x_50_1 = "Log path        : next to stealer.exe (nyx_debug.log)" ascii //weight: 50
        $x_40_2 = "[*] running decryptors..." ascii //weight: 40
        $x_30_3 = "[*] decryptors done, added:" ascii //weight: 30
        $x_20_4 = "[decrypt] steam.txt written" ascii //weight: 20
        $x_10_5 = "[decrypt] passwords_chrome.json written" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_BA_2147985240_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.BA!MTB"
        threat_id = "2147985240"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {43 8a 14 0a 42 8d 04 0b 43 32 14 0b 41 ff c1 48 63 c8 88 54 0c ?? 45 3b ?? 7c}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_AZ_2147985379_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.AZ!MTB"
        threat_id = "2147985379"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 8b 4c 24 48 48 8b 05 ?? ?? ?? ?? ba 00 10 00 00 41 b8 01 00 00 00 4c 8d 4c 24 38 ff d0 48 8b 44 24 48 8a 00 88 44 24 37 8b 4c 24 48 8a 44 24 37 0f b6 c0 31 c8 88 44 24 37 8a 44 24 37 b9 e8 03 00 00 ff 15}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Lazy_G_2147985679_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Lazy.G!MTB"
        threat_id = "2147985679"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Lazy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {49 89 c1 41 83 e1 ?? 46 0f b6 1c 0b 44 0f b6 0c 02 45 31 d1 41 83 c2 ?? 45 31 d9 44 88 0c 01 48 83 c0 ?? 4c 39 c0 75}  //weight: 30, accuracy: Low
        $x_20_2 = {44 31 d1 41 83 c2 ?? 83 e0 ?? 44 09 c8 31 c8 41 88 44 15 00 48 83 c2 ?? 4c 39 f2 75}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

