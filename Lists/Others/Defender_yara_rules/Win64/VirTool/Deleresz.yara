rule VirTool_Win64_Deleresz_A_2147983243_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win64/Deleresz.A"
        threat_id = "2147983243"
        type = "VirTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Deleresz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {57 56 48 89 d6 ?? ?? ?? ?? ?? ?? ?? 53 48 89 cb 48 89 e9 48 81 ec 78 01 00 00 48 8b ?? ?? ?? ?? ?? ff ?? ?? ?? ?? ?? ?? 48 89 d9 ff}  //weight: 1, accuracy: Low
        $x_1_2 = {31 c0 45 31 c9 31 c9 48 89 44 24 20 49 89 d8 ?? ?? ?? ?? ?? ?? ?? c7 44 24 28 01 00 00 00 ff}  //weight: 1, accuracy: Low
        $x_1_3 = {c6 44 24 30 00 ?? ?? ?? ?? ?? 45 31 c9 31 c9 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? c6 44 24 3c 00 ?? ?? ?? ?? ?? c7 44 24 2c ?? ?? ?? ?? 48 89 44 24 34 ff}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

