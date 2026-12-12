rule Trojan_Win32_WC2RAT_2147984123_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/WC2RAT!atmn"
        threat_id = "2147984123"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "WC2RAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "sc.exe" wide //weight: 10
        $x_10_2 = "query" wide //weight: 10
        $x_10_3 = "z34Host" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

