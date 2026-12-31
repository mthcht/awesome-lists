rule Trojan_Win64_Zinccask_AZ_2147983404_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zinccask.AZ!MTB"
        threat_id = "2147983404"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zinccask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {41 89 cc 44 2b e0 41 81 f2 7d 3f 41 26 31 d2 41 8b c0 41 f7 f2 41 89 c2 66 bd 39 61 81 f5 5d 61 00 00 89 c8 31 d2 66 f7 f5 66 b9 40 58 80 f1 41 d3 e0 23 c3 42 0f b7 04 30}  //weight: 2, accuracy: High
        $x_1_2 = {4d 8b d1 49 c1 e2 0d 4d 33 d1 4d 89 d0 49 c1 e8 07 4d 31 d0 4d 89 c1 49 c1 e1 11 4d 33 c8 4d 89 ca 4c 0f af d0 4d 33 d3 c1 e1 03 80 f1 38 4d 8b c2 49 d3 e8 44 30 04 16 48 ff c2}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zinccask_AB_2147983407_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zinccask.AB!MTB"
        threat_id = "2147983407"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zinccask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {48 8b ca 48 83 e1 07 75 28 4d 8b d3 49 c1 e2 0d 4d 33 d3 4d 89 d1 49 c1 e9 07 4d 33 ca 4d 89 cb 49 c1 e3 11 4d 31 cb 4d 89 da 4c 0f af d0 4d 33 d0 4d 89 d1 c1 e1 03 49 d3 e9 44 30 0c 16 48 ff c2 4c 39 e2 75 ba}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zinccask_PZ_2147984764_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zinccask.PZ!MTB"
        threat_id = "2147984764"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zinccask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 83 e1 07 75 1f 48 c1 c2 [0-8] 49 c1 e8 ?? ?? ?? ?? 4d 0f af c2 4d ?? ?? 49 c1 eb ?? ?? ?? ?? c1 e1 03 [0-3] 4d 8b c3 49 d3 e8 46 30 04 0e 49 ff c1 4d ?? ?? 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zinccask_PZ_2147984764_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zinccask.PZ!MTB"
        threat_id = "2147984764"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zinccask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_7_1 = {2e 64 61 74 61 00 00 00 80 69 05 00 00 10 00 00 00 5e 05 00 00 04 00 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 c0 2e 74 65 78 74 00 00 00 91 1f 02 00 00 80 05 00 00 20 02 00 00 62 05 00 00 00 00 00 00 00 00 00 00 00 00 00 20 00 00 60 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 2e 72 64 61 74 61 00 00 74 35 06 00 00 d0 07 00 00 36 06 00 00 a0 07 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40 2e 70 64 61 74 61}  //weight: 7, accuracy: Low
        $x_3_2 = "nwUQx8w7KXI74snpcHkbXN2cQXtdeCBo4g0vKw0EKHPhz1VsBNET73LiwROUuzks" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zinccask_BA_2147985372_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zinccask.BA!MTB"
        threat_id = "2147985372"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zinccask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {48 8b 09 48 8b d7 30 0a 48 ff c2 48 c1 c1 38 48 39 c2 75}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zinccask_BB_2147985410_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zinccask.BB!MTB"
        threat_id = "2147985410"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zinccask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {41 89 d3 41 29 cb 45 33 da 45 31 d8 44 2b c2 41 8b c8 48 89 3c 08}  //weight: 2, accuracy: High
        $x_1_2 = "JLI_CmdToArgs" ascii //weight: 1
        $x_2_3 = "LLD PDB" ascii //weight: 2
        $x_2_4 = "loader.dll" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

