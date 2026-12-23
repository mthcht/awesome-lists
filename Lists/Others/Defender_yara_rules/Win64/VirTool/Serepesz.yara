rule VirTool_Win64_Serepesz_A_2147985079_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Serepesz.A"
        threat_id = "2147985079"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Serepesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 89 44 24 38 48 c7 44 24 30 00 00 00 00 48 c7 44 24 28 00 00 00 00 48 8b 44 24 68 48 8b 40 10 48 89 44 24 20 41 b9 01 00 00 00 48 8b 44 24 68 44 8b 40 0c 48 8b 44 24 68 8b 50 08}  //weight: 1, accuracy: High
        $x_1_2 = {45 33 c0 33 d2 48 8b 4c 24 60 ff ?? ?? ?? ?? ?? 89 84 24 ?? 00 00 00 ff}  //weight: 1, accuracy: Low
        $x_1_3 = {48 c7 44 24 28 00 00 00 00 c7 44 24 20 00 00 00 00 4c 8b 4c 24 50 ?? ?? ?? ?? ?? ?? ?? 33 d2 33 c9 ff}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

