rule VirTool_Win64_Defepesz_A_2147985082_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Defepesz.A"
        threat_id = "2147985082"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Defepesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {bf 02 00 00 00 89 7d fb 48 89 7d ff 4c 89 7d 07 45 33 c9 ?? ?? ?? ?? ?? ?? ?? ?? e8 ?? ?? ?? ?? 8b f0 85 c0}  //weight: 1, accuracy: Low
        $x_1_2 = {48 8b cb 48 89 44 24 50 4c 89 74 24 20 45 33 c9 41 b8 01 00 00 00 ?? ?? ?? ?? ?? e8 ?? ?? ?? ?? 8b f0 85 c0}  //weight: 1, accuracy: Low
        $x_1_3 = {4c 89 7c 24 48 ?? ?? ?? ?? ?? 48 89 44 24 20 ?? ?? ?? ?? ?? ?? ?? 33 d2 41 b8 04 00 00 00 ?? ?? ?? ?? ?? ?? ?? ff ?? ?? ?? ?? ?? 8b d8 48 8b 4c 24 48 48 85 c9}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

