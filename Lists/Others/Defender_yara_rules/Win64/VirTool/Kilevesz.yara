rule VirTool_Win64_Kilevesz_A_2147983241_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Kilevesz.A"
        threat_id = "2147983241"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Kilevesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 c7 44 24 38 00 00 00 00 ?? ?? ?? ?? ?? 48 89 4c 24 30 [0-16] c7 44 24 28 04 00 00 00 48 89 4c 24 20 41 b9 04 00 00 00 48 8b c8 c7 44 24 60 77 77 77 77 ba 08 20 22 00 c7 44 24 58 00 00 00 00 c7 44 24 50 00 00 00 00 ff}  //weight: 1, accuracy: Low
        $x_1_2 = {45 33 c0 48 89 44 24 20 ?? ?? ?? ?? ?? ?? ?? 49 8b cd ff ?? ?? ?? ?? ?? 85 c0 ?? ?? 48 8b 55 d0 ?? ?? ?? ?? 48 8b 4c 24 60 ff}  //weight: 1, accuracy: Low
        $x_1_3 = {48 8b 84 24 80 00 00 00 41 b9 36 00 01 00 4c 89 6c 24 60 4d 8b c6 4c 89 6c 24 58 49 8b d6 4c 89 6c 24 50 48 8b cd 4c 89 6c 24 48 4c 89 6c 24 40 48 89 44 24 38 c7 44 24 30 01 00 00 00 c7 44 24 28 03 00 00 00 c7 44 24 20 01 00 00 00 ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

