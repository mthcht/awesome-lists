rule Trojan_Win32_ArcaneStealer_2147983860_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ArcaneStealer!atmn"
        threat_id = "2147983860"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ArcaneStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "45"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/create" wide //weight: 10
        $x_10_3 = "/sc ONLOGON" wide //weight: 10
        $x_10_4 = "/rl HIGHEST" wide //weight: 10
        $x_2_5 = {2f 00 74 00 6e 00 20 00 [0-1] 73 00 76 00 63 00 68 00 6f 00 73 00 74 00}  //weight: 2, accuracy: Low
        $x_2_6 = {2f 00 74 00 6e 00 20 00 [0-1] 68 00 74 74 70 00 73 00 3a 00 2f 00 2f 00 63 00 68 00 61 00 6d 00 70 00 69 00 6f 00 6e 00 2d 00 63 00 61 00 73 00 69 00 6e 00 6f 00 2d 00 70 00 7a 00 79 00 2e 00 62 00 75 00 7a 00 7a 00 2f 00}  //weight: 2, accuracy: Low
        $x_3_7 = {2f 00 74 00 72 00 20 00 [0-1] 43 00 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 53 00 75 00 62 00 44 00 69 00 72 00 5c 00 43 00 6c 00 69 00 65 00 6e 00 74 00 2e 00 65 00 78 00 65 00}  //weight: 3, accuracy: Low
        $x_3_8 = {2f 00 74 00 72 00 20 00 27 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 4c 00 6f 00 63 00 61 00 6c 00 5c 00 54 00 65 00 6d 00 70 00 5c 00 [0-10] 2e 00 65 00 78 00 65 00 [0-1] 27 00}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((4 of ($x_10_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((4 of ($x_10_*) and 2 of ($x_3_*))) or
            (all of ($x*))
        )
}

