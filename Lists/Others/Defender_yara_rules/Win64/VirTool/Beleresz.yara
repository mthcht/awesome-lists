rule VirTool_Win64_Beleresz_A_2147983244_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Beleresz.A"
        threat_id = "2147983244"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Beleresz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {31 d2 45 31 c9 31 c9 48 89 54 24 20 [0-21] c7 44 24 28 01 00 00 00 ff}  //weight: 1, accuracy: Low
        $x_1_2 = {41 b9 02 00 00 00 48 89 44 24 30 31 c0 [0-20] c7 44 24 44 04 01 00 00 48 c7 c1 02 00 00 80 48 89 44 24 20 ff ?? ?? ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
        $x_1_3 = {c6 44 24 30 00 ?? ?? ?? ?? ?? 45 31 c9 31 c9 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? c7 44 24 2c ?? ?? ?? ?? ?? ?? ?? ?? ?? 48 89 44 24 34 66 c7 44 24 3c}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

