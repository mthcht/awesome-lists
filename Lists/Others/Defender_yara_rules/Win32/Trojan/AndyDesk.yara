rule Trojan_Win32_AndyDesk_2147983233_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AndyDesk!atmn"
        threat_id = "2147983233"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AndyDesk"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "cmd.exe" wide //weight: 10
        $x_10_2 = "/c copy" wide //weight: 10
        $x_10_3 = "/Y C:\\ProgramData\\AnyDesk.exe" wide //weight: 10
        $x_10_4 = "C:\\ProgramData\\AnyDesk\\AnyDesk.exe" wide //weight: 10
        $x_10_5 = "2>&1" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

