rule Trojan_Win32_DenySuspVBCompile_B_2147984119_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/DenySuspVBCompile.B"
        threat_id = "2147984119"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "DenySuspVBCompile"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "\\vbc.exe" wide //weight: 10
        $x_10_2 = ".cmdline" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

