rule VirTool_Win64_Arkesz_A_2147984424_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Arkesz.A"
        threat_id = "2147984424"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Arkesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {c7 44 24 28 40 00 00 00 48 8b 4c 24 78 45 31 c0 ?? ?? ?? ?? ?? ?? ?? ?? c7 44 24 20 00 30 00 00 ?? ?? ?? ?? ?? ?? ?? ?? 48 c7 84 24 80 00 00 00 00 00 00 00 4c 89 b4 24 88 00 00 00 e8 ?? ?? ?? ?? 48 8b 4c 24 78}  //weight: 1, accuracy: Low
        $x_1_2 = {48 8b 94 24 80 00 00 00 4d 89 f1 49 89 f8 48 89 44 24 20 48 c7 84 24 ?? 00 00 00 00 00 00 00 e8 ?? ?? ?? ?? 4c 8b 4c 24 78 85 c0 ?? ?? 4c 3b b4 24}  //weight: 1, accuracy: Low
        $x_1_3 = {48 c7 44 24 48 00 00 00 00 ba ff ff 1f 00 48 c7 44 24 40 00 00 00 00 48 c7 44 24 38 00 00 00 00 c7 44 24 30 00 00 00 00 48 c7 44 24 28 00 00 00 00 48 89 44 24 20}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

