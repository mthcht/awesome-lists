rule Trojan_Win32_suschil_2147983582_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/suschil!atmn"
        threat_id = "2147983582"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "suschil"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "-NoProfile" wide //weight: 10
        $x_10_2 = "Select-String" wide //weight: 10
        $x_10_3 = "C:\\Windows\\system32\\drivers\\etc\\hosts\\" wide //weight: 10
        $x_10_4 = "-Pattern" wide //weight: 10
        $x_10_5 = "golden-age.shop\\" wide //weight: 10
        $x_10_6 = "-ErrorAction" wide //weight: 10
        $x_10_7 = "SilentlyContinue" wide //weight: 10
        $x_10_8 = "Add-Content" wide //weight: 10
        $x_10_9 = "191.217.250.227" wide //weight: 10
        $x_10_10 = "-Encoding" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

