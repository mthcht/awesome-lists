rule VirTool_Win64_Petejesz_A_2147985619_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Petejesz.A"
        threat_id = "2147985619"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Petejesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 b9 09 00 00 00 [0-20] 48 89 48 38 ?? ?? ?? ?? 48 89 44 24 28 ?? ?? ?? ?? ?? ?? ?? c7 44 24 20 03 00 00 00 ff ?? ?? ?? ?? ?? 85 c0 ?? ?? ?? ?? ?? ?? 48 8b 4d 87 ff}  //weight: 1, accuracy: Low
        $x_1_2 = {4c 8b c7 48 89 44 24 48 49 8b d4 ?? ?? ?? ?? ?? ?? ?? 48 89 44 24 40 48 89 5c 24 38 89 74 24 30 89 5c 24 28 48 89 5c 24 20 ff ?? ?? ?? ?? ?? 85 c0 ?? ?? ?? ?? ?? ?? ff}  //weight: 1, accuracy: Low
        $x_1_3 = {48 89 44 24 28 41 b9 02 00 00 00 45 33 c0 c7 44 24 20 01 00 00 00 ba ff 01 0f 00 ff ?? ?? ?? ?? ?? c7 05}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

