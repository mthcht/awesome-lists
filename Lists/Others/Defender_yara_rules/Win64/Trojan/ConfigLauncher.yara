rule Trojan_Win64_ConfigLauncher_A_2147985502_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ConfigLauncher.A"
        threat_id = "2147985502"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ConfigLauncher"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {8b c8 b8 c5 b3 a2 91 f7 e1 c1 ea 0a 69 c2 08 07 00 00 2b c8 81 c1 b0 04 00 00}  //weight: 6, accuracy: High
        $x_6_2 = {41 0f b7 00 4c 03 c5 66 89 01 48 03 cd 66 85 c0 75 ee 49 8b cf ff 15 ?? ?? ?? ?? 41 b8 01 00 00 00 49 8b d7 48 8b cf ff 15 ?? ?? ?? ?? 85 c0}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

