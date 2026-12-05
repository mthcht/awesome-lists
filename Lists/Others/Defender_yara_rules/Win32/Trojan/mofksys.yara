rule Trojan_Win32_mofksys_2147982335_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/mofksys!atmn"
        threat_id = "2147982335"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "mofksys"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "22"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "schtasks" wide //weight: 5
        $x_10_2 = "c:\\windows\\resources\\svchost.exe" wide //weight: 10
        $x_7_3 = "/sc daily" wide //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_mofksys_2147982335_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/mofksys!atmn"
        threat_id = "2147982335"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "mofksys"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "52"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/create" wide //weight: 10
        $x_10_3 = {2f 00 74 00 6e 00 20 00 [0-1] 73 00 76 00 63 00 68 00 6f 00 73 00 74 00}  //weight: 10, accuracy: Low
        $x_10_4 = {2f 00 74 00 72 00 20 00 [0-1] 63 00 3a 00 5c 00 77 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 72 00 65 00 73 00 6f 00 75 00 72 00 63 00 65 00 73 00 5c 00 73 00 76 00 63 00 68 00 6f 00 73 00 74 00 2e 00 65 00 78 00 65 00}  //weight: 10, accuracy: Low
        $x_10_5 = "/sc daily" wide //weight: 10
        $x_2_6 = "/st 08:33" wide //weight: 2
        $x_2_7 = "/st 13:47" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((5 of ($x_10_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

