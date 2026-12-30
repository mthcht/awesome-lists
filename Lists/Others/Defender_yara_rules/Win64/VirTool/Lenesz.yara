rule VirTool_Win64_Lenesz_A_2147985615_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Lenesz.A"
        threat_id = "2147985615"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Lenesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4c 8b 45 50 48 8b 9d d0 10 00 00 48 8b d3 49 8b cf ff ?? ?? ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
        $x_1_2 = {89 5c 24 28 c7 44 24 20 00 30 00 00 ?? ?? ?? ?? 45 33 c0 ?? ?? ?? ?? 48 8b cf 48 8b 40 10 ff}  //weight: 1, accuracy: Low
        $x_1_3 = {48 8b cb 49 8b 46 58 ff ?? ?? ?? ?? ?? c1 e8 1f 84 c0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

