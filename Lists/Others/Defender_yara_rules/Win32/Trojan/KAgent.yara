rule Trojan_Win32_KAgent_2147983581_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/KAgent!atmn"
        threat_id = "2147983581"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "KAgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/CREATE" wide //weight: 10
        $x_10_3 = "/TN WinUpdate" wide //weight: 10
        $x_10_4 = {2f 00 54 00 52 00 20 00 [0-1] 5c 00 5c 00 [0-15] 5c 00 41 00 44 00 4d 00 49 00 4e 00 24 00 5c 00 54 00 65 00 6d 00 70 00 5c 00 [0-9] 2e 00 65 00 78 00 65 00}  //weight: 10, accuracy: Low
        $x_10_5 = "/SC ONCE" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

