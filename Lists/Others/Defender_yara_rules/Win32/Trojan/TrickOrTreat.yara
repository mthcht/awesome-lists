rule Trojan_Win32_TrickOrTreat_2147985310_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/TrickOrTreat!atmn"
        threat_id = "2147985310"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "TrickOrTreat"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "https://prostyshkatest.live/download/ofgBRrVl/harhis.exe" wide //weight: 3
        $x_2_2 = "try { Add-MpPreference -ExclusionPath '" wide //weight: 2
        $x_2_3 = "add_exclusions.ps1" wide //weight: 2
        $x_1_4 = "defender_exclusions_after" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

