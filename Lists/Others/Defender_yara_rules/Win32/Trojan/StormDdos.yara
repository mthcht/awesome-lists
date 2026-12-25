rule Trojan_Win32_StormDdos_A_2147985283_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/StormDdos.A"
        threat_id = "2147985283"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "StormDdos"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_7_1 = {8b 4e 50 8b 46 34 6a 40 68 00 30 00 00 51 50 ff b5 ?? ?? ?? ?? 89 8d ?? ?? ?? ?? 89 85 ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 8b d8 85 db}  //weight: 7, accuracy: Low
        $x_7_2 = {6a 00 ff 76 54 57 53 ff b5 ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 85 c0 74 ?? 0f b7 46 14 33 c9 83 c0 18 89 8d ?? ?? ?? ?? 03 c6 33 d2 89 85 ?? ?? ?? ?? 66 3b 56 06}  //weight: 7, accuracy: Low
        $x_8_3 = "schtasks.exe /create /tn \"%s\" /tr \"%s\" /sc onstart /ru SYSTEM /rl highest /f" ascii //weight: 8
        $x_8_4 = "Storm ddos DNS" ascii //weight: 8
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_8_*) and 1 of ($x_7_*))) or
            ((2 of ($x_8_*))) or
            (all of ($x*))
        )
}

