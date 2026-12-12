rule Trojan_Win64_Solarisloader_BA_2147982464_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Solarisloader.BA!MTB"
        threat_id = "2147982464"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Solarisloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8b c7 43 8d 0c 30 c1 e0 0d 41 ff c0 33 f8 8b c7 c1 e8 11 33 f8 8b c7 c1 e0 05 33 f8 48 8b 45 ?? 40 8a d7 80 f2 ?? 88 14 01 45 3b c5 72}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Solarisloader_BB_2147983626_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Solarisloader.BB!MTB"
        threat_id = "2147983626"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Solarisloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0f b6 c9 0f b6 b4 0c ?? ?? ?? ?? 40 88 b4 14 ?? ?? ?? ?? 88 84 0c ?? ?? ?? ?? 02 84 14 ?? ?? ?? ?? 0f b6 c0 0f b6 84 04 ?? ?? ?? ?? 43 30 04 01 49 83 c0 01 4c 8b 8c 24 ?? ?? ?? ?? 48 8b 84 24 ?? ?? ?? ?? 4c 29 c8 4c 39 c0 77}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Solarisloader_NM_2147983650_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Solarisloader.NM!MTB"
        threat_id = "2147983650"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Solarisloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {74 1d 48 8d 05 ?? ?? 00 00 41 8a 04 00 41 88 04 18 41 ff c0 8b 15 ?? ?? 00 00 44 3b c2 72 e3 41 b9 10 00 00 00}  //weight: 2, accuracy: Low
        $x_2_2 = {41 8a 02 41 0f b7 12 04 20 0f b6 c8 66 83 ea 41 41 0f b6 02 66 83 fa 19 4d 8d 52 02 0f 47 c8 41 6b c3 21 0f b6 c9 03 c8 44 8b d9 48 83 eb 01}  //weight: 2, accuracy: High
        $x_1_3 = "%USERPROFILE%" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Solarisloader_BD_2147984143_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Solarisloader.BD!MTB"
        threat_id = "2147984143"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Solarisloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {41 31 c8 41 f7 d0 09 c8 44 21 c0 01 c0 29 c2 89 d0 24 ?? 00 c0 80 f2 ?? 00 c2 48 8b 45 ?? 88 54 05 00 48 8b 45 ?? 89 c1 83 e1 01 48 83 c8 01 48 01 c8 48 89 45 60 48 8b 45 ?? 48 83 f8 13 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

