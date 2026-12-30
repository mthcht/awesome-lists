rule Trojan_Win64_VAlleyrat_YBM_2147984728_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VAlleyrat.YBM!MTB"
        threat_id = "2147984728"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VAlleyrat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8a 55 ff 8d 04 31 30 10 41 8b 15 ?? ?? ?? ?? 3b ca 72 ed}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VAlleyrat_YBU_2147985661_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VAlleyrat.YBU!MTB"
        threat_id = "2147985661"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VAlleyrat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {32 14 08 48 83 7b 18 0f 76 05 48 8b 03 eb ?? 48 8b c3 88 14 08 48 ff c1 48}  //weight: 11, accuracy: Low
        $x_1_2 = "\\\\.\\KernelEraseDrv" wide //weight: 1
        $x_1_3 = "\\System_Module.drv" wide //weight: 1
        $x_1_4 = "AntiVirusDisableNotify" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VAlleyrat_YBV_2147985662_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VAlleyrat.YBV!MTB"
        threat_id = "2147985662"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VAlleyrat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {49 83 c5 04 49 8d 44 24 01 49 c1 e4 05 42 c7 04 23 4c 8b d1 b8 66 42 89 54 23 04 4a c7 44 23 06 00 00 ff 25}  //weight: 10, accuracy: High
        $x_4_2 = {44 31 f3 40 8a 2f 48 ff c7 40 84 ed 75 e7 81 f3 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 48 8d 7e 01}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_VAlleyrat_YBW_2147985663_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VAlleyrat.YBW!MTB"
        threat_id = "2147985663"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VAlleyrat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0f b6 c0 8a 0c 24 0f b6 c9 33 c1 89 44 24 ?? c6 44 24 0e}  //weight: 10, accuracy: Low
        $x_4_2 = {0f b6 c0 8a 0c 24 0f b6 c9 33 c1}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

