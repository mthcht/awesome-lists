rule Trojan_Win32_powcod_2147983232_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/powcod!atmn"
        threat_id = "2147983232"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "powcod"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "cmd.exe" wide //weight: 10
        $x_10_2 = "/c call" wide //weight: 10
        $x_10_3 = {5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 4c 00 6f 00 63 00 61 00 6c 00 5c 00 4d 00 69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 43 00 61 00 63 00 68 00 65 00 73 00 5c 00 [0-15] 2e 00 63 00 6d 00 64 00}  //weight: 10, accuracy: Low
        $x_10_4 = "attrib" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

