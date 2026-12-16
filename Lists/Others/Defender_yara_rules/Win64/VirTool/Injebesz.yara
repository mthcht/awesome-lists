rule VirTool_Win64_Injebesz_A_2147984423_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Injebesz.A"
        threat_id = "2147984423"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Injebesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 89 44 24 48 ?? ?? ?? ?? ?? ?? ?? 48 89 44 24 40 ?? ?? ?? ?? ?? ?? ?? 48 89 44 24 38 4c 89 74 24 30 c7 44 24 28 04 00 00 08 44 89 74 24 20 45 33 c9 45 33 c0 33 d2 ?? ?? ?? ?? ?? ?? ?? c5 f8 77 41}  //weight: 1, accuracy: Low
        $x_1_2 = {48 89 44 24 20 4c 8b cb 4c 8b 85 88 00 00 00 48 8b 55 28 e8 ?? ?? ?? ?? 85 c0 ?? ?? ?? ?? ?? ?? 48 39 5d 50}  //weight: 1, accuracy: Low
        $x_1_3 = {48 89 44 24 20 41 b9 40 00 00 00 [0-20] 48 8b 4d 08 e8 ?? ?? ?? ?? 85 c0 ?? ?? 4c 89 74 24 20 45 33 c9 45 33 c0 48 8b 55 28 48 8b 4d 18 e8 ?? ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

