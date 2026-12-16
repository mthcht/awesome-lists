rule VirTool_Win64_Repeisz_A_2147984421_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Repeisz.A"
        threat_id = "2147984421"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Repeisz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 b9 04 00 00 00 41 b8 00 30 00 00 48 8b d3 33 c9 ff ?? ?? ?? ?? ?? 48 8b f8 48 85 c0}  //weight: 1, accuracy: Low
        $x_1_2 = {c7 44 24 58 00 00 00 00 41 b8 20 00 00 00 48 8b d3 48 8b cf ff ?? ?? ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
        $x_1_3 = {48 89 45 38 4c 89 75 d8 48 c7 45 e0 00 00 00 00 48 c7 45 b8 00 00 00 00 ?? ?? ?? ?? ?? 48 8b ce ff ?? ?? ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

