rule VirTool_Win64_Shedelesz_A_2147985621_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Shedelesz.A"
        threat_id = "2147985621"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Shedelesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {45 31 c9 41 b8 ff 0f 00 00 ?? ?? ?? ?? ?? ?? ?? ?? 48 89 e9 ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
        $x_1_2 = {41 b9 40 00 00 00 41 b8 00 30 00 00 89 f2 31 c9 ff ?? ?? ?? ?? ?? 48 8b 6c 24 48 48 89 c7 48 85 c0}  //weight: 1, accuracy: Low
        $x_1_3 = {41 89 f0 48 89 ea 48 89 c1 e8 ?? ?? ?? ?? 48 89 e9 e8 ?? ?? ?? ?? ff}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

