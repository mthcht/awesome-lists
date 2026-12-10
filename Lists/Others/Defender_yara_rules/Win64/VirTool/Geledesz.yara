rule VirTool_Win64_Geledesz_A_2147983905_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Geledesz.A"
        threat_id = "2147983905"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Geledesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {c7 44 24 20 04 00 00 00 ff [0-16] 45 31 c9 41 89 f0 ?? ?? ?? ?? ?? 48 89 d9 48 89 44 24 20 c7 44 24 28 10 00 00 00 ff}  //weight: 1, accuracy: Low
        $x_1_2 = {48 63 d2 48 8b 04 d0 ba 00 20 00 00 48 89 44 24 20 e8 ?? ?? ?? ?? 45 31 c9 ?? ?? ?? ?? ?? ?? ?? ?? 48 89 f1 41 89 c0 ff}  //weight: 1, accuracy: Low
        $x_1_3 = {c6 84 04 30 28 00 00 00 ff [0-18] 4c 89 f1 e8 ?? ?? ?? ?? 48 85 c0 ?? ?? ?? ?? ?? ?? ba 3b 00 00 00 48 89 f1 e8 ?? ?? ?? ?? 48 85 c0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

