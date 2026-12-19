rule Trojan_Win64_WardenStealer_BZ_2147981455_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/WardenStealer.BZ!MTB"
        threat_id = "2147981455"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "WardenStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4d 8b 14 09 4c 33 d0 44 8b 1d d6 d2 08 00 65 48 8b 34 25 58 00 00 00 4e 8b 1c de 4f 89 94 0b 50 00 00 00 49 03 c0 ff c2 49 83 c1 08 83 fa 23 72 cf}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_WardenStealer_A_2147983901_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/WardenStealer.A!MTB"
        threat_id = "2147983901"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "WardenStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {89 f1 48 2b 4c 24 ?? 48 29 ca 48 83 c3 ?? 48 31 d3 48 8b 54 24 ?? 48 2b da 48 31 d3 48 3b c3}  //weight: 30, accuracy: Low
        $x_20_2 = {d8 40 30 f3 28 d8 44 28 f8 40 30 f0 0f b6 c0}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_WardenStealer_MK_2147984351_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/WardenStealer.MK!MTB"
        threat_id = "2147984351"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "WardenStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 89 c0 66 45 33 04 0b 44 8b 15 c5 d6 0c 00 65 4c 8b 0c 25 58 00 00 00 4f 8b 14 d1 66 47 89 84 1a 78 00 00 00 ff c2 05 39 d0 ff ff 49 83 c3 02 83 fa 04}  //weight: 20, accuracy: High
        $x_15_2 = {65 4c 8b 14 25 58 00 00 00 4f 8b 04 c2 45 8b 14 0b 44 03 d0 47 89 94 18 68 00 00 00 ff c2 05 a3 4c cd 47 49 83 c3 04 83 fa 03}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_WardenStealer_WP_2147984799_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/WardenStealer.WP!MTB"
        threat_id = "2147984799"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "WardenStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4c 8b c2 49 c1 e8 ?? 4c 33 c2 4d 0f af c1 4d 8b d0 49 c1 ea ?? 4d 33 d0 c1 e1 ?? 4d 8b c2 49 d3 e8 46 30 04 1e 49 ff c3 4d 39 fb 75}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

