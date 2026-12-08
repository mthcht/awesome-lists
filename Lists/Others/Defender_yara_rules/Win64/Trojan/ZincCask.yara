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

