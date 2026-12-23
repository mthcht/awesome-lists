rule VirTool_Win64_Serelesz_A_2147985080_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Serelesz.A"
        threat_id = "2147985080"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Serelesz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 89 44 24 28 c7 44 24 20 01 00 00 00 41 b9 02 00 00 00 45 33 c0 ba ff 01 0f 00 48 8b 4c 24 70 ff ?? ?? ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
        $x_1_2 = {41 b9 04 00 00 00 ?? ?? ?? ?? ?? ba 0c 00 00 00 48 8b 4c 24 78 ff ?? ?? ?? ?? ?? 85 c0}  //weight: 1, accuracy: Low
        $x_1_3 = {48 89 44 24 48 48 c7 44 24 40 00 00 00 00 48 c7 44 24 38 00 00 00 00 c7 44 24 30 10 04 00 00 c7 44 24 28 00 00 00 00 48 c7 44 24 20 00 00 00 00 45 33 c9 [0-21] 48 8b}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

