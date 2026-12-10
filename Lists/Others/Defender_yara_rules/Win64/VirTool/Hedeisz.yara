rule VirTool_Win64_Hedeisz_A_2147983911_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Hedeisz.A"
        threat_id = "2147983911"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Hedeisz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 b9 04 00 00 00 49 89 f8 48 89 f2 48 c7 84 24 b8 00 00 00 01 00 00 00 [0-18] 48 83 c9 ff 4c 89 b4 24 b0 00 00 00 48 89 44 24 20 ff ?? ?? ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
        $x_1_2 = {32 14 01 41 88 14 04 48 83 c0 01 48 83 f8 20 ?? ?? 45 31 c9 31 d2 31 c9 4c 89 a4 24 c8 00 00 00 4c 89 8c 24 a8 00 00 00 49 89 d8 ?? ?? ?? ?? ?? ?? ?? ?? c7 84 24 c0 00 00 00}  //weight: 1, accuracy: Low
        $x_1_3 = {45 31 c0 48 83 c9 ff 4d 89 e1 4d 89 75 00 45 31 f6 48 89 da 49 c7 45 08 01 00 00 00 4c 89 b4 24 c0 00 00 00 48 c7 84 24 d0 00 00 00 01 00 00 00 c7 44 24 28 04 00 00 00 c7 44 24 20 00 30 00 00 ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

