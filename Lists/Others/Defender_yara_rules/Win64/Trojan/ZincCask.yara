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

