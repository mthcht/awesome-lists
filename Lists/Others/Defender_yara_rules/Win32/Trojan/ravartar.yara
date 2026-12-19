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
        $x_10_1 = "cscript" wide //weight: 10
        $x_10_2 = "//nologo" wide //weight: 10
        $x_10_3 = "\\popup.vbs" wide //weight: 10
        $x_10_4 = "confirm" wide //weight: 10
        $x_10_5 = "?????????????????" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ravartar_2147983012_1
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
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "/c ping" wide //weight: 10
        $x_10_2 = "-n 3" wide //weight: 10
        $x_10_3 = "127.0.0.1" wide //weight: 10
        $x_10_4 = ">nul" wide //weight: 10
        $x_10_5 = {43 00 3a 00 5c 00 50 00 72 00 6f 00 67 00 72 00 61 00 6d 00 20 00 46 00 69 00 6c 00 65 00 73 00 5c 00 [0-8] 5c 00 [0-8] 2e 00 65 00 78 00 65 00}  //weight: 10, accuracy: Low
        $x_10_6 = "rmdir" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ravartar_2147983012_2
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
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "/c ping" wide //weight: 10
        $x_10_2 = "127.0.0.1" wide //weight: 10
        $x_10_3 = ">nul" wide //weight: 10
        $x_10_4 = {2f 00 71 00 20 00 43 00 3a 00 5c 00 50 00 72 00 6f 00 67 00 72 00 61 00 6d 00 20 00 46 00 69 00 6c 00 65 00 73 00 5c 00 [0-4] 65 00 73 00 7a 00 30 00 5c 00 [0-8] 2e 00 65 00 78 00 65 00}  //weight: 10, accuracy: Low
        $x_10_5 = "rmdir" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_ravartar_2147983012_3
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

