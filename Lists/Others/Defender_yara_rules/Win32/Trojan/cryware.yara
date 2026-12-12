rule Trojan_Win32_cryware_2147984122_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/cryware!atmn"
        threat_id = "2147984122"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "cryware"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "Create" wide //weight: 10
        $x_10_2 = {2f 00 54 00 4e 00 20 00 [0-1] 4d 00 69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 55 00 70 00 64 00 61 00 74 00 65 00 5c 00 57 00 55 00 48 00 65 00 61 00 6c 00 74 00 68 00}  //weight: 10, accuracy: Low
        $x_10_3 = {2f 00 58 00 4d 00 4c 00 20 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 4c 00 6f 00 63 00 61 00 6c 00 5c 00 54 00 65 00 6d 00 70 00 5c 00 77 00 75 00 5f 00 68 00 65 00 61 00 6c 00 74 00 68 00 5f 00 75 00 2e 00 78 00 6d 00 6c 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

