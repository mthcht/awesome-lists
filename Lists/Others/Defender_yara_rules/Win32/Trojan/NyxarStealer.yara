rule Trojan_Win32_NyxarStealer_2147983234_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/NyxarStealer!atmn"
        threat_id = "2147983234"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "NyxarStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "query" wide //weight: 10
        $x_10_2 = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run" wide //weight: 10
        $x_10_3 = "/v WindowsUpdateCache" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_NyxarStealer_2147983234_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/NyxarStealer!atmn"
        threat_id = "2147983234"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "NyxarStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "cmd.exe" wide //weight: 10
        $x_10_2 = "query" wide //weight: 10
        $x_10_3 = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run" wide //weight: 10
        $x_10_4 = "WindowsUpdateCache" wide //weight: 10
        $x_10_5 = "2>nul" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_NyxarStealer_2147983234_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/NyxarStealer!atmn"
        threat_id = "2147983234"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "NyxarStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "70"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "powershell.exe" wide //weight: 10
        $x_10_2 = "-NoProfile" wide //weight: 10
        $x_10_3 = "-WindowStyle Hidden" wide //weight: 10
        $x_10_4 = "-ExecutionPolicy Bypass" wide //weight: 10
        $x_10_5 = {2d 00 43 00 6f 00 6d 00 6d 00 61 00 6e 00 64 00 20 00 [0-1] 63 00 6d 00 64 00 20 00 2f 00 63 00 20 00 27 00 72 00 65 00 67 00 20 00 61 00 64 00 64 00}  //weight: 10, accuracy: Low
        $x_10_6 = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run" wide //weight: 10
        $x_10_7 = "NyxarWorkerState" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_NyxarStealer_2147983234_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/NyxarStealer!atmn"
        threat_id = "2147983234"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "NyxarStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "72"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "powershell.exe" wide //weight: 10
        $x_10_2 = "-NoProfile" wide //weight: 10
        $x_10_3 = "-WindowStyle Hidden" wide //weight: 10
        $x_10_4 = "-ExecutionPolicy Bypass" wide //weight: 10
        $x_10_5 = {2d 00 43 00 6f 00 6d 00 6d 00 61 00 6e 00 64 00 20 00 [0-1] 63 00 6d 00 64 00 20 00 2f 00 63 00 20 00 27 00 72 00 65 00 67 00 20 00 71 00 75 00 65 00 72 00 79 00}  //weight: 10, accuracy: Low
        $x_10_6 = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run" wide //weight: 10
        $x_10_7 = "2>nul'" wide //weight: 10
        $x_2_8 = "WindowsUpdateCache" wide //weight: 2
        $x_2_9 = "NyxarWorkerState" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((7 of ($x_10_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

