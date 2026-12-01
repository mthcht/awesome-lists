rule Trojan_Win32_MASSLogger_2147983096_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/MASSLogger!atmn"
        threat_id = "2147983096"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "MASSLogger"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/run" wide //weight: 10
        $x_10_3 = {2f 00 74 00 6e 00 20 00 [0-1] 52 00 65 00 6e 00 64 00 65 00 72 00 52 00 75 00 6e 00 6e 00 65 00 72 00 32 00 37 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

