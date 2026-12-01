rule Trojan_Win32_Gracing_2147983094_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Gracing!atmn"
        threat_id = "2147983094"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Gracing"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "\\Software\\Microsoft\\Windows\\CurrentVersion\\" wide //weight: 10
        $x_10_2 = "/t REG_SZ" wide //weight: 10
        $x_2_3 = "/v MicrosoftEdgeUpdate" wide //weight: 2
        $x_2_4 = "/v NIKClient" wide //weight: 2
        $x_2_5 = "/v EdgeUpdateHost" wide //weight: 2
        $x_3_6 = "\\AppData\\Local\\EdgeRuntime\\EdgeRuntime.exe" wide //weight: 3
        $x_3_7 = "\\AppData\\Roaming\\Microsoft\\Windows\\Network\\svchost.exe\\" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_10_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_3_*))) or
            (all of ($x*))
        )
}

