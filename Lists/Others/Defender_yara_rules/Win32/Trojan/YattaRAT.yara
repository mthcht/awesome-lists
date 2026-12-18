rule Trojan_Win32_YattaRAT_2147984687_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/YattaRAT!atmn"
        threat_id = "2147984687"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "YattaRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks.exe" wide //weight: 10
        $x_10_2 = "/Create" wide //weight: 10
        $x_10_3 = {2f 00 54 00 4e 00 20 00 [0-1] 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 41 00 70 00 70 00 4d 00 61 00 6e 00 61 00 67 00 65 00 72 00 54 00 61 00 73 00 6b 00}  //weight: 10, accuracy: Low
        $x_10_4 = {2f 00 54 00 52 00 20 00 [0-30] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 41 00 70 00 70 00 4d 00 61 00 6e 00 61 00 67 00 65 00 72 00 5c 00 77 00 69 00 6e 00 6d 00 67 00 72 00 2e 00 65 00 78 00 65 00}  //weight: 10, accuracy: Low
        $x_10_5 = "/SC ONLOGON" wide //weight: 10
        $x_10_6 = "/RL HIGHEST" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

