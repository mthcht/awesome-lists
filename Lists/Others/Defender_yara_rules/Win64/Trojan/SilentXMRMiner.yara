rule Trojan_Win64_SilentXMRMiner_A_2147984242_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SilentXMRMiner.A"
        threat_id = "2147984242"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SilentXMRMiner"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {41 b8 08 00 00 00 0f 10 44 1f e4 8b 44 1f fc f2 0f 10 4c 1f f4 0f 10 7c 1f b4 89 85 ?? ?? ?? ?? 0f 10 74 1f c4 44 0f 10 44 1f d4}  //weight: 8, accuracy: Low
        $x_8_2 = {4c 8d 44 24 ?? 4c 8b bd ?? ?? ?? ?? 41 b9 20 00 00 00 4d 2b fd 49 8b cd 49 8b d7 e8 ?? ?? ?? ?? 4c 8b 65 ?? 4c 8d 44 24 ?? 48 8b 55 ?? 41 b9 20 00 00 00 49 2b d4 49 8b cc e8 ?? ?? ?? ?? 0f 57 e4}  //weight: 8, accuracy: Low
        $x_8_3 = {80 3a 5c 75 0d 45 84 c0 74 05 45 32 c0 eb 03 c6 02 5f 48 ff c2 49 3b d1 75 e6}  //weight: 8, accuracy: High
        $x_8_4 = {3c 0f b6 db 3b d0 41 0f 42 dc 1b 00 ff 15 ?? ?? ?? ?? 8b c8 b8 d3 4d 62 10 2b 4d ?? f7 e1 c1 ea 06 6b 85 ?? ?? ?? ?? 3c 0f b6 db 3b d0 41 0f 42 dc}  //weight: 8, accuracy: Low
        $x_6_5 = "SXMRNTV1" ascii //weight: 6
        $x_6_6 = "Global\\SXM_" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_8_*) and 2 of ($x_6_*))) or
            ((2 of ($x_8_*))) or
            (all of ($x*))
        )
}

