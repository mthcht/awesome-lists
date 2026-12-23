rule VirTool_Win64_Shredusz_A_2147985077_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Shredusz.A"
        threat_id = "2147985077"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Shredusz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {c7 44 24 20 01 00 00 00 41 b9 40 00 00 00 41 b8 02 00 00 00 [0-20] e8}  //weight: 1, accuracy: Low
        $x_1_2 = {4c 8b 4c 24 50 4d 2b ca 0f b6 85 40 03 00 00 88 44 24 20 [0-23] e8}  //weight: 1, accuracy: Low
        $x_1_3 = {48 8b 4c 24 50 49 2b ca 0f b6 85 40 03 00 00 88 44 24 28 48 89 4c 24 20 [0-50] e8}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

