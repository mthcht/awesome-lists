rule Trojan_Win32_Malscript_2147984805_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malscript!atmn"
        threat_id = "2147984805"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malscript"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "schtasks.exe" wide //weight: 10
        $x_10_2 = "/create" wide //weight: 10
        $x_10_3 = "/tn MicrosoftEdgeUpdateTask" wide //weight: 10
        $x_10_4 = "/tr C:\\ProgramData\\.k-x\\run.cmd" wide //weight: 10
        $x_10_5 = "/sc minute" wide //weight: 10
        $x_10_6 = "/mo 5" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

