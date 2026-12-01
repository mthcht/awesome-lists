rule Trojan_Win32_Gh0stRAT_2147983092_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Gh0stRAT!atmn"
        threat_id = "2147983092"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Gh0stRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "/c ping" wide //weight: 10
        $x_10_2 = "127.0.0.1" wide //weight: 10
        $x_10_3 = "-n 2&rd" wide //weight: 10
        $x_10_4 = "\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\XNM" wide //weight: 10
        $x_10_5 = "/Q C:\\Install..\\&rd" wide //weight: 10
        $x_10_6 = "/S C:\\Install\\" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

