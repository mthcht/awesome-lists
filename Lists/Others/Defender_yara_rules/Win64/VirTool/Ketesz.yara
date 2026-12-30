rule VirTool_Win64_Ketesz_A_2147985614_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Ketesz.A"
        threat_id = "2147985614"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Ketesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {44 89 7c 24 30 ?? ?? ?? ?? ?? 48 8b c8 4c 89 7c 24 28 41 b9 00 30 00 00 c7 44 24 20 04 00 00 00 ?? ?? ?? ?? ?? ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
        $x_1_2 = {41 b9 40 00 00 00 ?? ?? ?? ?? ?? 48 8b c8 [0-16] 48 89 44 24 20 ?? ?? ?? 85 c0 ?? ?? ?? ?? ?? ?? ff ?? ?? ?? ?? ?? 41 b9 20 00 00 00 ?? ?? ?? ?? ?? 48 8b c8}  //weight: 1, accuracy: Low
        $x_1_3 = {4c 8b c6 48 8b d7 48 8b c8 ff [0-18] 48 c7 44 24 58 00 00 00 00 e8}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

