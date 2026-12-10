rule Trojan_Win64_Adaptix_ABTS_2147973810_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Adaptix.ABTS!MTB"
        threat_id = "2147973810"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Adaptix"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {49 8b c0 48 8d 15 ?? ?? ?? ?? 83 e0 0f 49 ff c0 8a 04 10 30 01 48 ff c1 49 83 e9}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Adaptix_LR_2147983886_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Adaptix.LR!MTB"
        threat_id = "2147983886"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Adaptix"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {41 0f b6 0c 00 31 d1 83 c2 07 41 88 0c 04 48 83 c0 01 48 83 f8 0c}  //weight: 20, accuracy: High
        $x_10_2 = {8d 14 92 8d 54 50 d0 81 fa ff 00 00 00 77 ?? 0f be 41 01 48 83 c1 01 84 c0}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

