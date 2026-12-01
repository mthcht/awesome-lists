rule Trojan_Win64_GhostRAT_A_2147897903_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/GhostRAT.A!MTB"
        threat_id = "2147897903"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "GhostRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {41 fe c0 86 c2 45 32 c8 4e 8d 44 04 10 66 41 8b 5c 08 cf c1 44 04 df ?? 0f}  //weight: 30, accuracy: Low
        $x_20_2 = {8b 0c 38 66 41 c1 c0 ?? 41 33 c9 8b e8 41 8b d8 0f b7 d0 0f c9}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_GhostRAT_A_2147897903_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/GhostRAT.A!MTB"
        threat_id = "2147897903"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "GhostRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8b c1 41 83 c3 ?? 48 c1 e8 ?? 48 ff c2 8a 04 28 41 88 02 48 8b c1 48 c1 e8}  //weight: 2, accuracy: Low
        $x_2_2 = "%s\\shell\\open\\command" ascii //weight: 2
        $x_2_3 = "%-24s %-15s" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_GhostRAT_ARA_2147946569_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/GhostRAT.ARA!MTB"
        threat_id = "2147946569"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "GhostRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "\\Release\\Code_Shellcode.pdb" ascii //weight: 2
        $x_2_2 = "VFPower" ascii //weight: 2
        $x_2_3 = "zhuxianlu" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_GhostRAT_ARA_2147946569_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/GhostRAT.ARA!MTB"
        threat_id = "2147946569"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "GhostRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "/SC ONLOGON /RL HIGHEST /F /RU SYSTEM" wide //weight: 2
        $x_2_2 = "156.226.183.237" ascii //weight: 2
        $x_2_3 = "schtasks /CRE" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_GhostRAT_ARAC_2147962574_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/GhostRAT.ARAC!MTB"
        threat_id = "2147962574"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "GhostRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0f b6 14 02 30 91 50 ac 00 10 46 81 e6 ff 00 00 80 79 08}  //weight: 2, accuracy: High
        $x_2_2 = "\\Release\\ddd.pdb" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_GhostRAT_AC_2147980422_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/GhostRAT.AC!MTB"
        threat_id = "2147980422"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "GhostRAT"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {8a 02 32 c4 88 02 42 49 85 c9 75}  //weight: 10, accuracy: High
        $x_7_2 = "WgsThPUC8msTx4cRvSYWDLHX" ascii //weight: 7
        $x_3_3 = "n5J8Hz9wcQmf5MisqZaJdNe7IQO" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

