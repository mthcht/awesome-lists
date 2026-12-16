rule VirTool_Win64_Heresz_A_2147984418_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Heresz.A"
        threat_id = "2147984418"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Heresz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4c 89 5c 24 38 48 8b [0-16] 41 b8 20 00 00 00 49 29 c2 4c 89 ?? ?? ?? ?? ?? 42 0f b6 14 10 88 15 ?? ?? ?? ?? 42 c6 04 10 cc 48 8b ?? ?? ?? ?? ?? 48 8b}  //weight: 1, accuracy: Low
        $x_1_2 = {41 b8 04 00 00 00 48 8b ?? ?? ?? ?? ?? 4c 89 54 24 20 41 ?? ?? 48 8b ?? ?? ?? ?? ?? 0f b6 ?? ?? ?? ?? ?? 48 8b ?? ?? ?? ?? ?? 4c 8b 54 24 20 88 0c 02 48 8b}  //weight: 1, accuracy: Low
        $x_1_3 = {48 83 ec 28 48 8b 4c 24 38 ?? ?? ?? ?? ?? e8 ?? ?? ?? ?? 48 83 c4 28 48 89 c1 48 83 c4 08 41 5a}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

