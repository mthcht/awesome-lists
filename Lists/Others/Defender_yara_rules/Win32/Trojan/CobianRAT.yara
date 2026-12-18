rule Trojan_Win32_CobianRAT_2147984686_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/CobianRAT!atmn"
        threat_id = "2147984686"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "CobianRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "sc.exe" wide //weight: 10
        $x_10_2 = "create" wide //weight: 10
        $x_10_3 = {62 00 69 00 6e 00 50 00 61 00 74 00 68 00 3d 00 20 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 4c 00 6f 00 63 00 61 00 6c 00 5c 00 4d 00 69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 44 00 65 00 66 00 65 00 6e 00 64 00 65 00 72 00 53 00 65 00 72 00 76 00 69 00 63 00 65 00 2e 00 65 00 78 00 65 00}  //weight: 10, accuracy: Low
        $x_10_4 = "start= auto" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

