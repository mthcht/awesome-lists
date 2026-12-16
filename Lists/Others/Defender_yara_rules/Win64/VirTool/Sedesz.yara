rule VirTool_Win64_Sedesz_A_2147984422_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Sedesz.A"
        threat_id = "2147984422"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Sedesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {c7 44 24 20 04 00 00 00 33 d2 41 b9 00 30 00 00 41 b8 0a 00 00 00 48 8b 4d f8 ff ?? ?? ?? ?? ?? 4c 8b f0 48 85 c0 44 8b 64 24 3c}  //weight: 1, accuracy: Low
        $x_1_2 = {4c 89 6c 24 20 41 b9 0a 00 00 00 ?? ?? ?? ?? ?? ?? ?? 48 8b d0 48 8b 4d f8 ff ?? ?? ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
        $x_1_3 = {48 8b 4c 24 30 ?? ?? ?? ?? ?? 48 c7 44 24 28 00 00 00 00 45 33 c9 33 d2 48 c7 44 24 20 00 00 00 00 48 89 5c 24 50 ff}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

