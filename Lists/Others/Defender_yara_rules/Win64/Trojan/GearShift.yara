rule Trojan_Win64_GearShift_AG_2147984008_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/GearShift.AG!MTB"
        threat_id = "2147984008"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "GearShift"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4c 8b c7 48 8b cf 49 f7 d8 66 90 0f b6 01 38 04 0a 75 22 48 ff c1 49 8d 04 08 49 3b c3}  //weight: 1, accuracy: High
        $x_2_2 = {4c 8b cd 45 33 c0 33 d2 49 8b cc 44 89 6c 24 28 48 89 7c 24 20 ff 15 ?? ?? ?? ?? ba 01 00 00 00 4c 8d 4c 24 44 44 8d 42 3f 48 8b cb 48 8b f8 44 89 6c 24 44}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

