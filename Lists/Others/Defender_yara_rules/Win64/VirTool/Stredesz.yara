rule VirTool_Win64_Stredesz_A_2147983909_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Stredesz.A"
        threat_id = "2147983909"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Stredesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {c7 84 24 a4 03 00 00 03 00 00 00 48 89 44 24 28 c7 44 24 20 01 00 00 00 0f 11 84 24 78 02 00 00 ff ?? ?? ?? ?? ?? 41 89 c1 85 c0}  //weight: 1, accuracy: Low
        $x_1_2 = {48 8b 53 40 4c 8b 44 24 60 45 31 c9 ?? ?? ?? ?? ?? ?? ?? ?? e8}  //weight: 1, accuracy: Low
        $x_1_3 = {48 8b 8c 24 98 00 00 00 48 c7 44 24 50 00 00 00 00 49 89 d0 48 c7 44 24 48 00 00 00 00 48 c7 44 24 40 00 00 00 00 48 89 44 24 38 c7 44 24 30 00 00 00 00 c7 44 24 28 03 00 00 00 c7 44 24 20 10 00 00 00 ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

