rule VirTool_Win64_Ambesz_A_2147983247_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Ambesz.A"
        threat_id = "2147983247"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Ambesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {44 8b c0 33 d2 b9 ff ff 1f 00 ff ?? ?? 48 8b e8 48 85 c0}  //weight: 1, accuracy: Low
        $x_1_2 = {49 8b e9 c6 44 24 30 c3 48 8b da 48 89 44 24 20 4d 8b f0 48 8b f9 48 8b d5 48 8b cb 41 b9 04 00 00 00 41 b8 01 00 00 00 ff}  //weight: 1, accuracy: High
        $x_1_3 = {41 b9 01 00 00 00 48 c7 44 24 20 00 00 00 00 ?? ?? ?? ?? ?? 48 8b d5 48 8b cb 41 ?? ?? 41 b9 01 00 00 00 48 c7 44 24 20 00 00 00 00 ?? ?? ?? ?? ?? 48 8b d6 48 8b cb 41}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

