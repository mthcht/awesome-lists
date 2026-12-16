rule VirTool_Win64_Fetesz_A_2147984417_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Fetesz.A"
        threat_id = "2147984417"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Fetesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 89 50 28 48 8b 85 e8 00 00 00 c7 40 30 00 00 00 00 48 8b 85 e8 00 00 00 c7 40 34 00 00 00 00 48 8b 85 e8 00 00 00 48 83 c0 38 41 b8 10 00 00 00 ba 00 00 00 00 48 89 c1 e8}  //weight: 1, accuracy: High
        $x_1_2 = {48 8b 85 98 00 00 00 48 89 85 d8 00 00 00 83 bd a4 00 00 00 00 ?? ?? ?? ?? ?? ?? 48 8b 85 d8 00 00 00 41 b8 53 00 00 00 48 89 c1 e8}  //weight: 1, accuracy: Low
        $x_1_3 = {8b 85 d0 00 00 00 48 98 48 c1 e0 04 48 89 c2 ?? ?? ?? ?? ?? ?? ?? 48 8b 14 02 4c 8b 8d c8 00 00 00 48 8b 85 b8 00 00 00 ?? ?? ?? ?? 48 89 4c 24 20 48 89 c1 ?? ?? ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

