rule VirTool_Win64_Ledesz_A_2147983246_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Ledesz.A"
        threat_id = "2147983246"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Ledesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 c7 44 24 48 00 00 00 00 ?? ?? ?? ?? 48 89 54 24 40 48 c7 44 24 38 00 00 00 00 ?? ?? ?? ?? ?? ?? ?? 48 89 54 24 30 48 c7 44 24 28 00 00 00 00 48 c7 44 24 20 00 00 00 00 41 b9 00 00 00 00 41 b8 00 00 00 00 ba 00 00 00 00}  //weight: 1, accuracy: Low
        $x_1_2 = {48 8b 45 e8 8b 40 10 89 c0 41 b9 04 00 00 00 41 b8 00 30 00 00 48 89 c2 b9 00 00 00 00 48 8b ?? ?? ?? ?? ?? ff}  //weight: 1, accuracy: Low
        $x_1_3 = {48 83 7d f8 00 ?? ?? 48 8b 55 f0 ?? ?? ?? ?? 48 8b 45 f8 49 89 c9 41 b8 20 00 00 00 48 89 c1 48 8b ?? ?? ?? ?? ?? ff ?? 85 c0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

