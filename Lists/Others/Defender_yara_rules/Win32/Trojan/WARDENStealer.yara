rule Trojan_Win32_WARDENStealer_2147983097_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/WARDENStealer!atmn"
        threat_id = "2147983097"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "WARDENStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "powershell.exe" wide //weight: 10
        $x_10_2 = "-NoProfile" wide //weight: 10
        $x_10_3 = "-WindowStyle Hidden" wide //weight: 10
        $x_10_4 = "-EncodedCommand JABkAGkAcgA9AEoAbwBpAG4ALQBQAGEAdABoACAAJABlAG4AdgA6AEwATwBDAEEATABBAFAAUABEAEEAVABB" wide //weight: 10
        $x_10_5 = "AGgAdAB0AHAAcwA6AC8ALwB0AC0AdAByAHUAcwB0AHIAZQBzAHQALgBjAG8AbQAv" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

