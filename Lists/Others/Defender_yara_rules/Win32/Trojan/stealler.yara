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
        threshold = "22"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/Delete" wide //weight: 10
        $x_2_3 = "/TN MicrosoftEdgeUpdateTaskMachine" wide //weight: 2
        $x_2_4 = {2f 00 54 00 4e 00 20 00 [0-1] 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 41 00 70 00 70 00 4d 00 61 00 6e 00 61 00 67 00 65 00 72 00 54 00 61 00 73 00 6b 00}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_10_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_stealler_2147983231_1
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

