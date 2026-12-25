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

rule Trojan_Win32_WARDENStealer_2147983097_1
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
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "C:\\ProgramData\\Common Files\\scheornoung.dat" ascii //weight: 3
        $x_3_2 = "C:\\Program Files\\thesis\\ulsauerg.cfg" ascii //weight: 3
        $x_2_3 = "grelifean.pdb" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_WARDENStealer_2147983097_2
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
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "pomudium.pdb" ascii //weight: 3
        $x_2_2 = "nq7iZjW0vt_U1WwQWsfrom different two were animal their good" ascii //weight: 2
        $x_2_3 = "house animal who good more these IkRoWtUNa-TLBIgRC8oaBhcsJDjMd9" ascii //weight: 2
        $x_1_4 = "the down follow of no place the around house and" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

