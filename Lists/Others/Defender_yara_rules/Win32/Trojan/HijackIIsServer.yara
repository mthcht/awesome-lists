rule Trojan_Win32_HijackIIsServer_A_2147984489_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/HijackIIsServer.A!wcontain"
        threat_id = "2147984489"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "HijackIIsServer"
        severity = "Critical"
        info = "wcontain: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {63 00 6d 00 64 00 2e 00 65 00 78 00 65 00 [0-32] 2f 00 63 00}  //weight: 10, accuracy: Low
        $x_10_2 = "powershell.exe" wide //weight: 10
        $x_10_3 = "certutil.exe" wide //weight: 10
        $x_10_4 = "curl.exe" wide //weight: 10
        $x_10_5 = "wget.exe" wide //weight: 10
        $x_10_6 = "mshta.exe" wide //weight: 10
        $x_10_7 = "appcmd.exe" wide //weight: 10
        $x_10_8 = "bitsadmin.exe" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

