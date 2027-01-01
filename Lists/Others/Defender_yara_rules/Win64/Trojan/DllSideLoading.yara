rule Trojan_Win64_DllSideLoading_PH_2147976080_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllSideLoading.PH!MTB"
        threat_id = "2147976080"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllSideLoading"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8b d0 b9 01 00 00 00 48 89 94 24 c0 00 00 00 49 b8 2d 7f 95 4c 2d f4 51 58 48 b8 55 55 55 55 55 55 55 55 48 89 84 24 40 14 00 00}  //weight: 1, accuracy: High
        $x_4_2 = {48 8b c2 48 c1 e8 3e 48 33 d0 49 0f af d0 48 03 d1 48 89 94 cc c0 00 00 00 48 ff c1 48 81 f9 38 01 00 00 72 db}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllSideLoading_PI_2147976124_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllSideLoading.PI!MTB"
        threat_id = "2147976124"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllSideLoading"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 83 c6 1a 48 03 d2 48 c1 c2 20 49 8b c4 48 0f af d8 48 c1 c3 1f 48 03 d3 48 c1 c2 21 8a 06 32 c2 88 07 48 ff c6 48 ff c7 ff c9 75}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllSideLoading_PI_2147976124_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllSideLoading.PI!MTB"
        threat_id = "2147976124"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllSideLoading"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 b8 93 9b 83 9e 87 89 9e cc 48 89 44 24 ?? 48 b8 9f 99 83 81 85 93 9b 83 48 89 44 24 ?? 31 c0 48 83 f8 0d 74 0a 80 74 04 ?? cc 48 ff c0 eb}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_DllSideLoading_PJ_2147976145_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DllSideLoading.PJ!MTB"
        threat_id = "2147976145"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DllSideLoading"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "decrypted t=%u" ascii //weight: 1
        $x_3_2 = {33 c0 3b c1 73 16 4c 8b 4d 90 8a 54 05 e0 8d 34 18 42 30 14 0e 41 03 c6 3b c1 72}  //weight: 3, accuracy: High
        $x_1_3 = {4c 8b 74 24 ?? 0f 1f 40 ?? 0f 1f 84 00 00 00 00 00 0f b6 84 0c ?? 00 00 00 8d 1c 31 41 30 04 1e ff c1 3b ca 72}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_3_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

