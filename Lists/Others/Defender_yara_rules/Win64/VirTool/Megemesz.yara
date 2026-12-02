rule VirTool_Win64_Megemesz_A_2147983248_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Megemesz.A"
        threat_id = "2147983248"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Megemesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4c 89 74 24 38 ?? ?? ?? ?? ?? 48 89 45 80 ?? ?? ?? ?? ?? ?? ?? ?? ?? 44 89 7d ?? 48 89 44 24 30 41 b9 14 00 00 00 44 89 74 24 28 ba 08 28 50 c3 48 8b ce 4c 89 74 24 20 44 89 74 24 78 ff}  //weight: 1, accuracy: Low
        $x_1_2 = {41 b8 10 00 00 00 ?? ?? ?? ?? 48 8b cf ff ?? ?? ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
        $x_1_3 = {45 33 c0 33 d2 48 8b ce ff ?? ?? ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

