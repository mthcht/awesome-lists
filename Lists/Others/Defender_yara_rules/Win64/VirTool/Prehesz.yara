rule VirTool_Win64_Prehesz_A_2147983245_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Prehesz.A"
        threat_id = "2147983245"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Prehesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8b b4 24 d0 04 00 00 ?? ?? ?? ?? ?? ?? ?? 48 89 44 24 48 45 33 c9 ?? ?? ?? ?? 45 33 c0 48 89 44 24 40 ?? ?? ?? ?? ?? ?? ?? 48 89 44 24 38 4c 89 7c 24 30 c7 44 24 28 04 00 00 08 44 89 7c 24 20 ff}  //weight: 1, accuracy: Low
        $x_1_2 = {41 b9 30 00 00 00 48 89 4c 24 20 ?? ?? ?? ?? ?? 48 8b 4c 24 60 33 d2 ff ?? 85 c0}  //weight: 1, accuracy: Low
        $x_1_3 = {8b 85 cc 01 00 00 ?? ?? ?? ?? 48 8b 4c 24 60 41 b9 14 01 00 00 8b 94 05 b8 01 00 00 ?? ?? ?? ?? 48 03 54 24 58 48 89 44 24 20 ff ?? ?? ?? ?? ?? 85 c0 ?? ?? 48 8b 4c 24 68 ff}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

