rule VirTool_Win64_Bedesz_A_2147984420_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Bedesz.A"
        threat_id = "2147984420"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Bedesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 b8 80 00 00 00 ba 00 00 00 00 48 89 c1 48 8b ?? ?? ?? ?? ?? ff ?? 48 89 45 f8 48 83 7d f8 00 ?? ?? ?? ?? ?? ?? ?? ?? ?? 48 8b 45 f8 41 b8 2b 00 00 00 48 89 c1 ?? ?? ?? ?? ?? 48 8b 45 f8 ba 80 00 00 00 48 89 c1}  //weight: 1, accuracy: Low
        $x_1_2 = {48 89 e5 48 83 ec 30 48 89 4d 10 e8 ?? ?? ?? ?? 48 c7 45 f8 80 69 67 ff ?? ?? ?? ?? 48 89 c2 b9 00 00 00 00 e8}  //weight: 1, accuracy: Low
        $x_1_3 = {48 c7 44 24 28 00 00 00 00 c7 44 24 20 00 00 00 00 41 b9 00 00 00 00 49 89 c0 ba 00 00 00 00 b9 00 00 00 00 48 8b ?? ?? ?? ?? ?? ff ?? 48 8b ?? ?? ?? ?? ?? 48 83 c0 01 48 89 ?? ?? ?? ?? ?? e8}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

