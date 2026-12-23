rule VirTool_Win64_Defebesz_A_2147985081_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Defebesz.A"
        threat_id = "2147985081"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Defebesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {44 0f b7 4e 04 41 83 c1 08 48 89 4c 24 38 ?? ?? ?? ?? ?? 48 89 44 24 30 89 4c 24 28 48 89 4c 24 20 4c 8b c6 ba a4 00 09 00 49 8b cc ff}  //weight: 1, accuracy: Low
        $x_1_2 = {48 8b d8 48 85 c0 [0-19] 48 8b c8 ff ?? ?? ?? ?? ?? 48 8b f8 ?? ?? ?? ?? ?? ?? ?? 48 8b cb ff ?? ?? ?? ?? ?? 48 89 45 77 48 85 ff}  //weight: 1, accuracy: Low
        $x_1_3 = {48 8b d3 48 83 7f 58 07 ?? ?? 48 8b 13 48 83 7f 38 07 ?? ?? 4d 8b 3f 45 33 c0 49 8b cf ff ?? ?? ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

