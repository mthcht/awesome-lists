rule VirTool_Win64_Serebesz_A_2147985078_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Serebesz.A"
        threat_id = "2147985078"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Serebesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 89 44 24 48 ?? ?? ?? ?? ?? 48 89 44 24 40 48 c7 44 24 38 00 00 00 00 48 c7 44 24 30 00 00 00 00 c7 44 24 28 00 00 00 08 c7 44 24 20 01 00 00 00 45 33 c9 45 33 c0 ?? ?? ?? ?? ?? ?? ?? ?? 33 c9 ff}  //weight: 1, accuracy: Low
        $x_1_2 = {8b 44 24 68 89 44 24 28 48 8b 44 24 60 48 89 44 24 20 41 b9 03 00 00 00 45 33 c0 48 8b 54 24 58 48 8b 4c 24 38 ff}  //weight: 1, accuracy: High
        $x_1_3 = {48 89 84 24 98 00 00 00 48 8b 44 24 58 48 8b 00 [0-32] 48 8b 4c 24 58 ff ?? ?? 89 44 24 30 83 7c 24 30 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

