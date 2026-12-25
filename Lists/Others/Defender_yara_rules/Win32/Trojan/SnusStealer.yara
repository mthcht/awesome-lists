rule Trojan_Win32_SnusStealer_2147985306_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SnusStealer!atmn"
        threat_id = "2147985306"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SnusStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "16"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "[+] Starting full cookie extraction (ALL cookies)..." ascii //weight: 3
        $x_3_2 = "SELECT host, name, path, value, expiry, isSecure FROM moz_cookies" ascii //weight: 3
        $x_2_3 = "- Scanning Firefox profile:" ascii //weight: 2
        $x_2_4 = "[!] Failed to copy Firefox database" ascii //weight: 2
        $x_2_5 = "cookies.sqlite" ascii //weight: 2
        $x_2_6 = "BraveSoftware/Brave-Browser/User Data" ascii //weight: 2
        $x_2_7 = "8515735867:AAFqxqI9SJ_ZX4k0yMRrSuNM6_-iX266QT4" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

