rule Trojan_Win64_ZincCask_SMW_2147982071_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.SMW!MTB"
        threat_id = "2147982071"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_7_1 = {44 8b 15 ed 5a 0c 00 65 4c 8b 1c 25 58 00 00 00 4f 8b 14 d3 44 0f b6 1c 0a 41 30 c3 45 88 9c 12 7d 00 00 00 04 4d 48 ff c2 83 fa 03 76 d2}  //weight: 7, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_AN_2147983675_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.AN!MTB"
        threat_id = "2147983675"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_2 = "IsProcessorFeaturePresent" ascii //weight: 1
        $x_1_3 = {8b c8 48 c1 e1 20 48 33 c8 48 8d 44 24 20 48 33 4c 24 20 48 33 c8}  //weight: 1, accuracy: High
        $x_2_4 = {00 4e 00 54 00 44 00 4c 00 4c 00 2e 00 44 00 4c 00 4c 00 00 00 [0-16] 00 2e 00 64 00 6c 00 6c 00 00 00 5c 00 5c 00 3f 00 5c 00 55 00 4e 00 43}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_PM_2147983786_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.PM!MTB"
        threat_id = "2147983786"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {89 c1 83 e1 07 8a 8c 0c 88 00 00 00 30 0c 07 48 83 c0 01 4c 3b e8 75}  //weight: 4, accuracy: High
        $x_3_2 = {48 c7 44 24 30 00 00 00 00 c7 44 24 28 00 00 00 00 c7 44 24 20 04 00 00 00 31 f6 41 89 d8 45 31 c9 4c 89 e1 ba 00 00 00 40 4d 8b fc ff}  //weight: 3, accuracy: High
        $x_2_3 = {44 8b 1d 11 48 0d 00 65 4c 8b 14 25 58 00 00 00 4f 8b 1c da 45 8b 14 10 44 33 d0 47 89 94 03 28 00 00 00 05 c3 f3 1e 72 ff c1 49 83 e8 fc 83 f9 06 76}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_DN_2147983797_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.DN!MTB"
        threat_id = "2147983797"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "LLD PDB" ascii //weight: 1
        $x_1_2 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_3 = "IsProcessorFeaturePresent" ascii //weight: 1
        $x_1_4 = {8b c8 48 c1 e1 20 48 33 c8 48 8d 44 24 20 48 33 4c 24 20 48 33 c8}  //weight: 1, accuracy: High
        $x_2_5 = {4c 4c 44 20 50 44 42 2e 01 00 00 00 [0-31] 2e 70 64 62 00}  //weight: 2, accuracy: Low
        $x_2_6 = {30 d1 48 0f 45 f3 44 39 c0 0f 92 c0 30 d0}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_EN_2147983805_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.EN!MTB"
        threat_id = "2147983805"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "LLD PDB" ascii //weight: 1
        $x_1_2 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_3 = "IsProcessorFeaturePresent" ascii //weight: 1
        $x_1_4 = {8b c8 48 c1 e1 20 48 33 c8 48 8d 44 24 20 48 33 4c 24 20 48 33 c8}  //weight: 1, accuracy: High
        $x_1_5 = {4c 4c 44 20 50 44 42 2e 01 00 00 00 [0-31] 2e 70 64 62 00}  //weight: 1, accuracy: Low
        $x_5_6 = {0f 92 c0 30 d0 41 3b ca 0f 92 c1 30 d1 48}  //weight: 5, accuracy: High
        $x_5_7 = {0f 92 c0 30 d0 44 39 d9 0f 92 c1 30 d1 48}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 5 of ($x_1_*))) or
            ((2 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_ZincCask_NV_2147983854_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.NV!MTB"
        threat_id = "2147983854"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {4d 8b 34 ca 49 8b b6 60 00 00 00 44 31 de f7 de 48 8d 8c 24 ?? 00 00 00 48 8d 15 ?? ?? ?? 00 41 b1 36 89 f7 49 89 f8 e8 ?? ?? 00 00 4d 8b 96 70 00 00 00 4c 8b 25 ?? ?? ?? 00 49 01 fc 4d 31 d4 49 31 fc 4a 8b 84 24 ?? 00 00 00 44 8b 5c 24 ?? 45 29 e3 41 29 f3 45 89 da 4c 39 d0}  //weight: 2, accuracy: Low
        $x_2_2 = {4d 8b 14 ca 4c 89 54 24 ?? 4d 8b 8a 58 00 00 00 4d 89 ca 44 8a 0d ?? ?? ?? 00 45 28 e9 41 80 c1 ?? 4c 89 d0 45 89 d0 4c 89 54 24 30 45 ?? c8 41 0f b6 c8 4c 8b 54 24 ?? 4d 89 14 0f 41 bb}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_NH_2147983855_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.NH!MTB"
        threat_id = "2147983855"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8b 34 f3 48 8b 9e 80 00 00 00 4c 31 db 21 df 42 88 bc 0c ?? 00 00 00 41 bb ?? ?? ?? ?? 48 8b b6 40 00 00 00 44 31 de 29 de 41 89 f3 48 89 c7 4c 39 d8}  //weight: 2, accuracy: Low
        $x_2_2 = {4a 8b 0c c1 48 8b 81 50 00 00 00 31 d0 41 31 f4 41 31 c4 41 0f b7 d4 48 89 94 24 ?? 00 00 00 49 39 d5}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_GN_2147983928_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.GN!MTB"
        threat_id = "2147983928"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "LLD PDB" ascii //weight: 1
        $x_1_2 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_3 = "IsProcessorFeaturePresent" ascii //weight: 1
        $x_1_4 = {8b c8 48 c1 e1 20 48 33 c8 48 8d 44 24 20 48 33 4c 24 20 48 33 c8}  //weight: 1, accuracy: High
        $x_1_5 = {4c 4c 44 20 50 44 42 2e 01 00 00 00 [0-31] 2e 70 64 62 00}  //weight: 1, accuracy: Low
        $x_5_6 = {30 d1 48 0f 44 f3 41 3b c2 0f 92 c0 30 d0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_BN_2147984005_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.BN!MTB"
        threat_id = "2147984005"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "LLD PDB" ascii //weight: 1
        $x_1_2 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_3 = "IsProcessorFeaturePresent" ascii //weight: 1
        $x_1_4 = {8b c8 48 c1 e1 20 48 33 c8 48 8d 44 24 20 48 33 4c 24 20 48 33 c8}  //weight: 1, accuracy: High
        $x_2_5 = {4c 4c 44 20 50 44 42 2e 01 00 00 00 [0-31] 2e 70 64 62 00}  //weight: 2, accuracy: Low
        $x_2_6 = {45 30 d0 41 f6 d0 44 88 02 48 83 c2 01 48 39 d0}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_HN_2147984006_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.HN!MTB"
        threat_id = "2147984006"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "LLD PDB" ascii //weight: 1
        $x_1_2 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_3 = "IsProcessorFeaturePresent" ascii //weight: 1
        $x_1_4 = {8b c8 48 c1 e1 20 48 33 c8 48 8d 44 24 20 48 33 4c 24 20 48 33 c8}  //weight: 1, accuracy: High
        $x_1_5 = {4c 4c 44 20 50 44 42 2e 01 00 00 00 [0-31] 2e 70 64 62 00}  //weight: 1, accuracy: Low
        $x_5_6 = {30 d1 48 0f 44 f3 44 39 c8 0f 92 c0 30 d0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_MK_2147984098_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.MK!MTB"
        threat_id = "2147984098"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8a 54 24 4f f6 da 80 f2 8d f6 da 80 c2 f9 0f b6 d2 49 39 d4}  //weight: 20, accuracy: High
        $x_15_2 = {30 0a 48 ff c2 48 c1 c1 38 48 3b d0}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_MK_2147984098_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.MK!MTB"
        threat_id = "2147984098"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {31 c0 8b c8 83 e1 07 8a 8c 0c 88 00 00 00 30 0c 07 48 ff c0 4c 39 e8 75 e9}  //weight: 5, accuracy: High
        $x_1_2 = "LLD PDB" ascii //weight: 1
        $x_1_3 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_4 = "IsProcessorFeaturePresent" ascii //weight: 1
        $x_1_5 = {8b c8 48 c1 e1 20 48 33 c8 48 8d 44 24 20 48 33 4c 24 20 48 33 c8}  //weight: 1, accuracy: High
        $x_2_6 = {4c 4c 44 20 50 44 42 2e 01 00 00 00 [0-31] 2e 70 64 62 00}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_YBR_2147984450_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.YBR!MTB"
        threat_id = "2147984450"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 d1 4d 8d 40 01 80 f2 33 ff c1 41 88 50 ff 81 f9 00 10 00 00 7c e8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_YBS_2147984451_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.YBS!MTB"
        threat_id = "2147984451"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 b8 3e 26 25 55 25 9b 62 23 49 33 c6 48 8d 8c 24 50 02 00 00 48 89 01 48 ba 0a 72 a3 8f ff 81 29 c9}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_KN_2147984640_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.KN!MTB"
        threat_id = "2147984640"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "LLD PDB" ascii //weight: 1
        $x_1_2 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_3 = "IsProcessorFeaturePresent" ascii //weight: 1
        $x_1_4 = {30 0a 48 ff c2 48 c1 c1}  //weight: 1, accuracy: High
        $x_2_5 = {13 49 ff c3 48 c1 c2 ?? 4d 89 c1 4c 39 d8 4c 0f 44}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_LN_2147984649_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.LN!MTB"
        threat_id = "2147984649"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "LLD PDB" ascii //weight: 1
        $x_1_2 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_3 = "IsProcessorFeaturePresent" ascii //weight: 1
        $x_1_4 = {30 11 48 ff c1 48 c1 c2 38}  //weight: 1, accuracy: High
        $x_2_5 = {48 8b 03 48 85 c0 74 09 e8 ?? ?? 00 00 84 c0 74 09 48 83 c3 10 48 3b de 75 e6}  //weight: 2, accuracy: Low
        $x_1_6 = {30 0a 48 ff c2 48 c1 c1 38}  //weight: 1, accuracy: High
        $x_1_7 = {4c 4c 44 20 50 44 42 2e 01 00 00 00 [0-31] 2e 70 64 62 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_ON_2147984761_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.ON!MTB"
        threat_id = "2147984761"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "LLD PDB" ascii //weight: 1
        $x_1_2 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_3 = "IsProcessorFeaturePresent" ascii //weight: 1
        $x_1_4 = {46 8a 9c 1c ?? ?? ?? ?? 41 f6 d3 44 32}  //weight: 1, accuracy: Low
        $x_2_5 = {48 8b 03 48 85 c0 74 09 e8 ?? ?? 00 00 84 c0 74 09 48 83 c3 10 48 3b de 75 e6}  //weight: 2, accuracy: Low
        $x_1_6 = {83 e1 07 8a 8c 0c}  //weight: 1, accuracy: High
        $x_1_7 = {4c 4c 44 20 50 44 42 2e 01 00 00 00 [0-31] 2e 70 64 62 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_PN_2147984922_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.PN!MTB"
        threat_id = "2147984922"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "LLD PDB" ascii //weight: 1
        $x_1_2 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_3 = "IsProcessorFeaturePresent" ascii //weight: 1
        $x_2_4 = {48 8b 03 48 85 c0 74 09 e8 ?? ?? 00 00 84 c0 74 09 48 83 c3 10 48 3b de 75 e6}  //weight: 2, accuracy: Low
        $x_1_5 = {4c 4c 44 20 50 44 42 2e 01 00 00 00 [0-31] 2e 70 64 62 00}  //weight: 1, accuracy: Low
        $x_1_6 = {49 8b c1 48 c1 e8 ?? 4c 31 c8 49}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_RN_2147985154_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.RN!MTB"
        threat_id = "2147985154"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "LLD PDB" ascii //weight: 1
        $x_1_2 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_3 = "IsProcessorFeaturePresent" ascii //weight: 1
        $x_2_4 = {48 8b 03 48 85 c0 74 09 e8 ?? ?? 00 00 84 c0 74 09 48 83 c3 10 48 3b de 75 e6}  //weight: 2, accuracy: Low
        $x_1_5 = {4c 4c 44 20 50 44 42 2e 01 00 00 00 [0-31] 2e 70 64 62 00}  //weight: 1, accuracy: Low
        $x_1_6 = {8b d0 48 c1 ea ?? 48 31 c2 48 0f}  //weight: 1, accuracy: Low
        $x_1_7 = {48 ff c2 fe c8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_SN_2147985271_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.SN!MTB"
        threat_id = "2147985271"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "LLD PDB" ascii //weight: 1
        $x_1_2 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_3 = "IsProcessorFeaturePresent" ascii //weight: 1
        $x_2_4 = {48 8b 03 48 85 c0 74 09 e8 ?? ?? 00 00 84 c0 74 09 48 83 c3 10 48 3b de 75 e6}  //weight: 2, accuracy: Low
        $x_1_5 = {4c 4c 44 20 50 44 42 2e 01 00 00 00 [0-31] 2e 70 64 62 00}  //weight: 1, accuracy: Low
        $x_1_6 = {87 06 83 e0 04 ba ?? 00 00 00 83 f2}  //weight: 1, accuracy: Low
        $x_1_7 = {4c 8d 74 24 30}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_TN_2147985443_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.TN!MTB"
        threat_id = "2147985443"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "LLD PDB" ascii //weight: 1
        $x_1_2 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_3 = "IsProcessorFeaturePresent" ascii //weight: 1
        $x_2_4 = {48 8b 03 48 85 c0 74 09 e8 ?? ?? 00 00 84 c0 74 09 48 83 c3 10 48 3b de 75 e6}  //weight: 2, accuracy: Low
        $x_1_5 = {4c 4c 44 20 50 44 42 2e 01 00 00 00 [0-31] 2e 70 64 62 00}  //weight: 1, accuracy: Low
        $x_1_6 = {41 c0 e2 07 41 c0 e0 05 41 80 e0 40 45 08 d0 41 c0 e8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_MV_2147985459_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.MV!MTB"
        threat_id = "2147985459"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 01 c2 4c 8b c2 49 c1 e8 18 4c 33 c2 4d 0f af c2 4d 8b d8 49 c1 eb 1c 4d 31 c3 c1 e1 03 80 f1 38 4d 8b c3 49 d3 e8 46 30 04 0e 49 ff c1 4d 3b cc 75}  //weight: 5, accuracy: High
        $x_1_2 = "LLD PDB" ascii //weight: 1
        $x_1_3 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_4 = "IsProcessorFeaturePresent" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_PV_2147985460_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.PV!MTB"
        threat_id = "2147985460"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {45 31 c0 44 8b 0d fd b2 0c 00 65 4c 8b 14 25 58 00 00 00 4f 8b 0c ca 4d 8b 14 08 49 01 c2 4f 89 94 01 08 00 00 00 4c 01 d8 ff c2 49 83 e8 f8 83 fa 06 76 cf}  //weight: 5, accuracy: High
        $x_5_2 = {48 8b 14 d1 66 89 82 ?? ?? ?? ?? 66 b8 25 ?? 35 53 6d 00 00 66 89 82 ?? 00 00 00 66 b8 ef df 35 ab c3 00 00 66 89 82 60 00 00 00 b0 48 34 a7 88 82 62 00 00 00 c6 82 63 00 00 00 01}  //weight: 5, accuracy: Low
        $x_1_3 = "LLD PDB" ascii //weight: 1
        $x_1_4 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_5 = "IsProcessorFeaturePresent" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_ZincCask_PAIB_2147985638_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZincCask.PAIB!MTB"
        threat_id = "2147985638"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZincCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {44 8a 0c 0f 41 f6 d1 41 30 d1 41 f6 d1 44 88 0c 0f 48 c1 c2 38 48 ff c1 48 3b c1 75}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

