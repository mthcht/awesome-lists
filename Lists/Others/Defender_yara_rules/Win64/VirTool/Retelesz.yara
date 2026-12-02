rule VirTool_Win64_Retelesz_A_2147983250_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Retelesz.A"
        threat_id = "2147983250"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Retelesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8b 85 c8 ff 0f 00 89 85 f4 ff 0f 00 8b 85 04 00 10 00 41 89 c0 ba 00 00 00 00 b9 ff ff 1f 00 48 8b ?? ?? ?? ?? ?? ff ?? 48 89 85 e8 ff 0f 00 48 83 bd e8 ff 0f 00 00}  //weight: 1, accuracy: Low
        $x_1_2 = {8b 95 f4 ff 0f 00 48 8b 85 e8 ff 0f 00 c7 44 24 20 40 00 00 00 41 b9 00 30 00 00 49 89 d0 ba 00 00 00 00 48 89 c1 48 8b ?? ?? ?? ?? ?? ff ?? 48 89 85 08 00 10 00}  //weight: 1, accuracy: Low
        $x_1_3 = {44 8b 85 f4 ff 0f 00 ?? ?? ?? ?? 48 8b 95 08 00 10 00 48 8b 85 e8 ff 0f 00 48 c7 44 24 20 00 00 00 00 4d 89 c1 49 89 c8 48 89 c1 48 8b ?? ?? ?? ?? ?? ff ?? 83 f8 01}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

