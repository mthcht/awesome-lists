rule Trojan_Win64_ZenCask_LH_2147983268_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ZenCask.LH!MTB"
        threat_id = "2147983268"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ZenCask"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4e 58 48 8b 56 60 41 b9 01 00 00 00 41 b8 01 00 00 00 e8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

