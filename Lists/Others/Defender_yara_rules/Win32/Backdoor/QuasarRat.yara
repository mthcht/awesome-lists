rule Backdoor_Win32_QuasarRat_2147985770_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win32/QuasarRat!atmn"
        threat_id = "2147985770"
        type = "Backdoor"
        platform = "Win32: Windows 32-bit platform"
        family = "QuasarRat"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "ZebraCommon.Messages.ReverseProxy" ascii //weight: 3
        $x_3_2 = "GetKeyloggerLogsDirectoryResponse" ascii //weight: 3
        $x_3_3 = "GetSystemSummaryDesktopImageResponse" ascii //weight: 3
        $x_3_4 = "Failed to creation shell session" wide //weight: 3
        $x_1_5 = "DoStartupItemAdd" ascii //weight: 1
        $x_1_6 = "HostsManager" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 1 of ($x_1_*))) or
            ((4 of ($x_3_*))) or
            (all of ($x*))
        )
}

