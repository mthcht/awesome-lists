rule Trojan_Win32_stealler_2147983231_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/stealler!atmn"
        threat_id = "2147983231"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "stealler"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "90"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "powershell.exe" wide //weight: 10
        $x_10_2 = "-ExecutionPolicy Bypass" wide //weight: 10
        $x_10_3 = "-WindowStyle Hidden" wide //weight: 10
        $x_10_4 = "-NoLogo" wide //weight: 10
        $x_10_5 = "-NoProfile" wide //weight: 10
        $x_10_6 = "-NonInteractive" wide //weight: 10
        $x_10_7 = "-Command & { try { $ErrorActionPreference='SilentlyContinue'; . '" wide //weight: 10
        $x_10_8 = "\\AppData\\Local\\Temp\\data\\.runner.ps1\"';" wide //weight: 10
        $x_10_9 = "catch" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

