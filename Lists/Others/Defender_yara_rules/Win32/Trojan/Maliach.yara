rule Trojan_Win32_Maliach_A_2147984388_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Maliach.A"
        threat_id = "2147984388"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Maliach"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {20 00 73 00 74 00 61 00 72 00 74 00 20 00 [0-16] 25 00 70 00 75 00 62 00 6c 00 69 00 63 00 25 00 5c 00 [0-128] 2e 00 65 00 78 00 65 00}  //weight: 1, accuracy: Low
        $x_1_2 = {20 00 73 00 74 00 61 00 72 00 74 00 20 00 [0-16] 5c 00 75 00 73 00 65 00 72 00 73 00 5c 00 70 00 75 00 62 00 6c 00 69 00 63 00 5c 00 [0-128] 2e 00 65 00 78 00 65 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win32_Maliach_B_2147984389_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Maliach.B"
        threat_id = "2147984389"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Maliach"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "41"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/create" wide //weight: 10
        $x_10_3 = "/ru SYSTEM" wide //weight: 10
        $x_10_4 = "/rl HIGHEST" wide //weight: 10
        $x_1_5 = {5c 00 77 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 66 00 6f 00 6e 00 74 00 73 00 5c 00 [0-48] 2e 00 65 00 78 00 65 00}  //weight: 1, accuracy: Low
        $x_1_6 = {25 00 77 00 69 00 6e 00 64 00 69 00 72 00 25 00 5c 00 66 00 6f 00 6e 00 74 00 73 00 5c 00 [0-48] 2e 00 65 00 78 00 65 00}  //weight: 1, accuracy: Low
        $x_1_7 = {25 00 73 00 79 00 73 00 74 00 65 00 6d 00 72 00 6f 00 6f 00 74 00 25 00 5c 00 66 00 6f 00 6e 00 74 00 73 00 5c 00 [0-48] 2e 00 65 00 78 00 65 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((4 of ($x_10_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

