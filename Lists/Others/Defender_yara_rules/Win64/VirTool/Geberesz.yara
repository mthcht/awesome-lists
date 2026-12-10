rule VirTool_Win64_Geberesz_A_2147983912_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Geberesz.A"
        threat_id = "2147983912"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Geberesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 89 f1 ba c2 00 00 00 45 31 c0 4d 89 f9 ?? ?? ?? 48 8b 55 e8 48 85 d2}  //weight: 1, accuracy: Low
        $x_1_2 = {48 8b 55 68 4c 8b 45 f0 ?? ?? ?? ?? 48 89 7c 24 20 48 89 f1 41 b9 40 00 00 00 ff ?? ?? ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
        $x_1_3 = {8b 8d b0 00 00 00 31 d2 45 31 c0 45 31 c9 ff ?? ?? ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

