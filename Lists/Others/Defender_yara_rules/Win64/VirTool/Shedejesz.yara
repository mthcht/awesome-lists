rule VirTool_Win64_Shedejesz_A_2147985622_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Shedejesz.A"
        threat_id = "2147985622"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Shedejesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {45 31 c9 41 b8 ff 0f 00 00 ?? ?? ?? ?? ?? ?? ?? ?? 48 89 e9 ff ?? 85 c0}  //weight: 1, accuracy: Low
        $x_1_2 = {48 8b 4c 24 70 85 c0 ?? ?? ?? ?? ?? ?? 45 31 db 49 89 d9 48 8b 94 24 80 00 00 00 4d 89 e0 4c 89 5c 24 20 ff}  //weight: 1, accuracy: Low
        $x_1_3 = {48 89 84 24 88 00 00 00 48 8b 84 24 80 00 00 00 ?? ?? ?? ?? ?? ?? ?? ?? 48 89 54 24 50 48 89 54 24 48 48 89 54 24 40 48 89 54 24 38 ba ff ff 1f 00 44 89 44 24 30 ?? ?? ?? ?? ?? ?? ?? ?? 4c 89 54 24 28 48 89 44 24 20 ff}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

