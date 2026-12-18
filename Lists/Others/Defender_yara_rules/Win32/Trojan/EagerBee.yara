rule Trojan_Win32_EagerBee_2147984682_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/EagerBee!atmn"
        threat_id = "2147984682"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "EagerBee"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "Cmd.exe" wide //weight: 10
        $x_10_2 = "/C start" wide //weight: 10
        $x_10_3 = {43 00 3a 00 5c 00 50 00 72 00 6f 00 67 00 72 00 61 00 6d 00 44 00 61 00 74 00 61 00 5c 00 4d 00 69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 5c 00 44 00 65 00 76 00 69 00 63 00 65 00 53 00 79 00 6e 00 63 00 5c 00 [0-15] 2e 00 64 00 6f 00 63 00 78 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

