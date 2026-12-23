rule VirTool_Win64_Mephesz_A_2147985076_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Mephesz.A"
        threat_id = "2147985076"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Mephesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8b 4c 24 48 89 da 45 31 c0 48 89 44 24 70 ?? ?? ?? ?? ?? ?? ?? ?? 48 89 44 24 78 48 8b ?? ?? ?? ?? ?? 44 8b 48 18 ?? ?? ?? ?? ?? 48 c7 44 24 28 00 00 00 00 48 89 44 24 30 48 c7 44 24 20 00 00 00 00}  //weight: 1, accuracy: Low
        $x_1_2 = {89 fe 49 8b 4d 00 0f 11 74 24 50 4d 89 f0 ?? ?? ?? ?? 0f 11 74 24 60 41 b9 30 00 00 00 ba 48 20 00 80 48 89 44 24 58 89 5c 24 68 c7 44 24 4c 00 00 00 00 48 c7 44 24 38 00 00 00 00 4c 89 7c 24 30 c7 44 24 28 30 00 00 00}  //weight: 1, accuracy: Low
        $x_1_3 = {45 31 c9 41 89 d8 c7 44 24 28 10 00 00 00 89 c8 83 c1 01 99 89 0d ?? ?? ?? ?? 48 8b ?? ?? ?? ?? ?? f7 3d [0-17] 48 63 d2 48 c1 e2 04 48 01 c2 48 89 54 24 20 48 89 f2 ff}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

