rule Trojan_Win32_ravartar_2147983012_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ravartar!atmn"
        threat_id = "2147983012"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ravartar"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "cmd.exe" wide //weight: 10
        $x_10_2 = "C:\\Windows\\System32\\curl.exe" wide //weight: 10
        $x_10_3 = "--connect-timeout 6" wide //weight: 10
        $x_10_4 = "--max-time 10" wide //weight: 10
        $x_10_5 = "https://aelcms.com/inv/b.php?g=1&h=x&c=Administrator" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

