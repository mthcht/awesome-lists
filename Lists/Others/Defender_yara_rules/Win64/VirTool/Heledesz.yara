rule VirTool_Win64_Heledesz_A_2147983910_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Heledesz.A"
        threat_id = "2147983910"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Heledesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {ba 00 00 20 00 33 c9 41 b9 40 00 00 00 41 b8 00 30 00 00 ff}  //weight: 1, accuracy: High
        $x_1_2 = {41 b9 01 00 00 00 48 89 44 24 20 ?? ?? ?? ?? ?? ?? ?? 44 89 b5 a0 00 00 00 33 d2 ff}  //weight: 1, accuracy: Low
        $x_1_3 = {41 b9 00 00 20 00 48 8b ?? ?? ?? ?? ?? 45 33 c0 c7 44 24 20 07 00 00 00 ff ?? ?? ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

