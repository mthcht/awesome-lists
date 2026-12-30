rule VirTool_Win32_Ceresz_A_2147985616_0
{
    meta:
        author = "defender2yara"
        detection_name = "VirTool:Win32/Ceresz.A"
        threat_id = "2147985616"
        type = "VirTool"
        platform = "Win32: Windows 32-bit platform"
        family = "Ceresz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {89 85 54 f2 ff ff a1 ?? ?? ?? ?? c7 44 24 08 01 00 00 00 c7 44 24 04 03 00 00 00 c7 04 24 02 00 00 00 89 85 3c f2 ff ff ff}  //weight: 1, accuracy: Low
        $x_1_2 = {89 7c 24 04 89 44 24 1c 31 c0 89 44 24 18 31 c0 89 4c 24 20 c7 44 24 14 02 00 00 00 89 44 24 10 89 44 24 0c 89 44 24 08 c7 04 24 01 00 00 80 ff}  //weight: 1, accuracy: High
        $x_1_3 = {89 bc 24 48 04 00 00 89 44 24 14 89 44 24 10 89 44 24 0c 31 c0 89 34 24 c7 44 24 08 02 00 00 01 89 44 24 04 ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

