rule VirTool_Win64_Crelesz_A_2147983908_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Crelesz.A"
        threat_id = "2147983908"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Crelesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4c 89 ea 41 b8 00 30 00 00 41 b9 04 00 00 00 ff ?? 48 89 c7 48 89 c1 31 d2 4d 89 e8 e8}  //weight: 1, accuracy: Low
        $x_1_2 = {44 89 c0 c1 e8 1f 41 c1 e8 11 41 81 e0 00 02 00 00 44 0b 04 81 c7 44 24 24 00 00 00 00 41 8b 4e 0c 41 8b 56 10 48 01 f9 49 89 d9 ff ?? 84 c0}  //weight: 1, accuracy: Low
        $x_1_3 = {48 89 f9 ba 01 00 00 00 45 31 c0 ff ?? 48 89 f9 ba 04 00 00 00 45 31 c0 ff}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

