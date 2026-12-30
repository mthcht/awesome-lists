rule VirTool_Win64_Ceresz_A_2147985617_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Ceresz.A"
        threat_id = "2147985617"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Ceresz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 b8 01 00 00 00 ba 03 00 00 00 89 4c 24 5c b9 02 00 00 00 48 89 44 24 68 ff ?? 48 89 44 24 48 48 83 f8 ff}  //weight: 1, accuracy: Low
        $x_1_2 = {48 89 44 24 40 ?? ?? ?? ?? ?? 45 31 c9 45 31 c0 48 89 54 24 30 48 89 da 89 4c 24 20 48 c7 c1 01 00 00 80 48 89 44 24 38 c7 44 24 28 02 00 00 00 ff}  //weight: 1, accuracy: Low
        $x_1_3 = {31 d2 31 c9 45 31 c9 41 b8 02 00 00 01 48 89 54 24 28 31 d2 89 4c 24 20 48 89 c1 ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

