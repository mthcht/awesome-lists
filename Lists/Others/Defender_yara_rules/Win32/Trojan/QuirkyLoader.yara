rule Trojan_Win32_QuirkyLoader_2147984124_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/QuirkyLoader!atmn"
        threat_id = "2147984124"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "QuirkyLoader"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "icacls" wide //weight: 10
        $x_10_2 = "C:\\ProgramData\\Microsoft\\WDF\\*.txt" wide //weight: 10
        $x_10_3 = "/grant Everyone:F" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_QuirkyLoader_2147984124_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/QuirkyLoader!atmn"
        threat_id = "2147984124"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "QuirkyLoader"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "powershell" wide //weight: 10
        $x_10_2 = "-NoProfile" wide //weight: 10
        $x_10_3 = "New-Object" wide //weight: 10
        $x_10_4 = "Security.Cryptography.RNGCryptoServiceProvider" wide //weight: 10
        $x_10_5 = "GetBytes" wide //weight: 10
        $x_10_6 = "[IO.File]::WriteAllText(" wide //weight: 10
        $x_10_7 = "C:\\ProgramData\\Microsoft\\WDF\\seed.txt" wide //weight: 10
        $x_10_8 = "-join" wide //weight: 10
        $x_10_9 = "ForEach-Object" wide //weight: 10
        $x_10_10 = ".ToString" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

