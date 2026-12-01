rule Trojan_Win32_PixyNetLoader_AB_2147983048_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/PixyNetLoader.AB!MTB"
        threat_id = "2147983048"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "PixyNetLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {8a 0c 3a 8a 44 24 28 32 c3 32 c1 88 04 3a 0f b6 c1 8a 4c 3a 01 03 d8 8b c3 c1 e8 08 32 44 24 2c 32 c1 88 44 3a 01 0f b6 c1 8a 4c 3a 02 03 d8 8b c3 c1 e8 10 32 44 24 30 32 c1 88 44 3a 02 0f b6 c1 8a 4c 3a 03 03 d8 8b c3 c1 e8 18 32 44 24 34 32 c1 88 44 3a 03 83 c2 04 0f b6 c1 03 d8 83 ee 01 75 9d}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_PixyNetLoader_AC_2147983113_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/PixyNetLoader.AC!MTB"
        threat_id = "2147983113"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "PixyNetLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {32 c3 32 c1 88 04 3a 0f b6 c1 8a 4c 3a 01 03 d8 8b c3 c1 e8 08 32 [0-2] 32 c1 88 44 3a 01 0f b6 c1 8a 4c 3a 02 03 d8 8b c3 c1 e8 10 32 [0-2] 32 c1 88 44 3a 02 0f b6 c1 8a 4c 3a 03 03 d8 8b c3 c1 e8 18 32 [0-2] 32 c1 88 44 3a 03 83 c2 04 0f b6 c1 03 d8 83 ee 01 75}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

