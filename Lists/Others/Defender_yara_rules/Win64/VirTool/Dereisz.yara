rule VirTool_Win64_Dereisz_A_2147983907_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Dereisz.A"
        threat_id = "2147983907"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Dereisz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4c 89 7c 24 30 c7 44 24 28 80 00 00 00 c7 44 24 20 03 00 00 00 45 33 c9 45 33 c0 ba 00 00 00 c0 ?? ?? ?? ?? ?? ?? ?? ff}  //weight: 1, accuracy: Low
        $x_1_2 = {4c 89 7c 24 38 ?? ?? ?? ?? ?? 48 89 44 24 30 c7 44 24 28 30 00 00 00 ?? ?? ?? ?? 48 89 44 24 20 41 b9 18 00 00 00 ?? ?? ?? ?? ?? ba 08 28 50 c3 49 8b ce ff}  //weight: 1, accuracy: Low
        $x_1_3 = {4c 89 7c 24 28 4c 89 7c 24 20 41 b9 10 00 00 00 ?? ?? ?? ?? ?? 33 d2 48 8b 4c 24 40 ff ?? ?? ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

