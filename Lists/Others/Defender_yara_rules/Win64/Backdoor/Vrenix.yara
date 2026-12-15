rule Backdoor_Win64_Vrenix_A_2147984237_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win64/Vrenix.A"
        threat_id = "2147984237"
        type = "Backdoor"
        platform = "Win64: Windows 64-bit platform"
        family = "Vrenix"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {4c 8b 2e 83 64 24 ?? 00 49 8b 4c 1d 00 49 8b 54 1d 08 41 b8 04 00 00 00 49 89 f9 41 ff d6}  //weight: 8, accuracy: Low
        $x_8_2 = {48 8b 06 48 8b 0c 18 48 8b 54 18 08 49 89 f8 e8 ?? ?? ?? ?? 49 ff c7 48 8b 46 08 48 83 c3 18}  //weight: 8, accuracy: Low
        $x_10_3 = {48 8b 06 83 64 24 ?? 00 48 8b 0c 18 48 8b 54 18 08 44 8b 44 18 10 49 89 f9 41 ff d6 49 ff c7}  //weight: 10, accuracy: Low
        $x_10_4 = {31 c0 48 39 c2 74 14 41 89 c1 41 83 e1 0f 47 8a 0c 08 44 30 0c 01 48 ff c0 eb e7 c3}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 1 of ($x_8_*))) or
            ((2 of ($x_10_*))) or
            (all of ($x*))
        )
}

