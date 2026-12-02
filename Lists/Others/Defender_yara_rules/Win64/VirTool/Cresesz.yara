rule VirTool_Win64_Cresesz_A_2147983249_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Cresesz.A"
        threat_id = "2147983249"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Cresesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 c7 44 24 28 00 00 00 00 48 c7 44 24 20 00 00 00 00 41 b9 10 00 00 00 49 89 d0 ba 00 00 00 00 48 89 c1 48 8b ?? ?? ?? ?? ?? ff}  //weight: 1, accuracy: Low
        $x_1_2 = {41 89 c0 ba 00 00 00 00 b9 00 04 00 00 48 8b ?? ?? ?? ?? ?? ff ?? 48 89 45 f0 48 83 7d f0 00}  //weight: 1, accuracy: Low
        $x_1_3 = {c7 45 84 00 00 00 00 48 8b 45 88 ?? ?? ?? ?? 4c 8b 45 e8 48 89 c1 41}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

