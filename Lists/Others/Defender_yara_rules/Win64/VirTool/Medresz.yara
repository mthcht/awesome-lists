rule VirTool_Win64_Medresz_A_2147985075_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Medresz.A"
        threat_id = "2147985075"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Medresz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 b9 04 00 00 00 41 b8 00 30 00 00 31 c9 ff ?? ?? ?? ?? ?? 48 89 c7 48 85 c0 ?? ?? ?? ?? ?? ?? 4d 89 e0 4c 89 f2 48 89 c1 e8 ?? ?? ?? ?? ?? ?? ?? ?? ?? 4c 89 e2 48 89 f9 41 b8 20 00 00 00 ff}  //weight: 1, accuracy: Low
        $x_1_2 = {44 89 7c 24 28 41 b8 ff ff ff ff ?? ?? ?? ?? ?? ?? ?? 48 89 c1 48 c7 44 24 30 00 00 00 00 44 89 7c 24 20 4c 8b 4b 40 e8 ?? ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
        $x_1_3 = {48 89 5c 24 20 48 8b 4c 24 60 45 31 c0 ?? ?? ?? ?? 41 b9 01 00 00 00 ?? ?? ?? ?? ?? ?? ?? 89 44 24 28 ff}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

