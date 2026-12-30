rule VirTool_Win64_Benesz_A_2147985618_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Benesz.A"
        threat_id = "2147985618"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Benesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4c 8b 4d 28 4c 8b 45 20 48 8b 55 18 48 8b 45 10 48 8b 4d 30 48 89 4c 24 20 48 89 c1 48 8b ?? ?? ?? ?? ?? ff}  //weight: 1, accuracy: Low
        $x_1_2 = {48 c7 44 24 30 00 00 00 00 c7 44 24 28 00 00 00 00 c7 44 24 20 00 00 00 00 49 89 d1 41 b8 00 00 00 00 ba 00 00 00 00 48 89 c1 48 8b ?? ?? ?? ?? ?? ff ?? 89 85}  //weight: 1, accuracy: Low
        $x_1_3 = {48 8b 85 c8 04 00 00 ?? ?? ?? ?? ?? ?? ?? 89 4c 24 28 ?? ?? ?? ?? ?? ?? ?? 48 89 4c 24 20 41 b9 01 00 00 00 41 b8 00 00 00 00 48 89 c1 48 8b ?? ?? ?? ?? ?? ff}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

