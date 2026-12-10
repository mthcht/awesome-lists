rule VirTool_Win64_Cretesz_A_2147983906_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Cretesz.A"
        threat_id = "2147983906"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Cretesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 c7 44 24 20 00 00 00 00 45 33 c9 45 33 c0 48 8b 54 24 48 48 8b 4c 24 40 e8}  //weight: 1, accuracy: High
        $x_1_2 = {c7 44 24 40 00 00 00 00 48 8b cf ff ?? ?? ?? ?? ?? 48 85 c0}  //weight: 1, accuracy: Low
        $x_1_3 = {45 33 c9 48 89 74 24 20 4c 8b c7 48 8b d3 48 8b 08 ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

