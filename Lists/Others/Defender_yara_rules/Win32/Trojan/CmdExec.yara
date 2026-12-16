rule Trojan_Win32_CmdExec_2147984407_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/CmdExec!atmn"
        threat_id = "2147984407"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "CmdExec"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "80"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "/c (net" wide //weight: 10
        $x_10_2 = "echo" wide //weight: 10
        $x_10_3 = "----" wide //weight: 10
        $x_10_4 = "localgroup" wide //weight: 10
        $x_10_5 = "administrators" wide //weight: 10
        $x_10_6 = "Remote Desktop Users" wide //weight: 10
        $x_10_7 = "%TEMP%\\e" wide //weight: 10
        $x_10_8 = "NEMESIIS-END>>%TEMP%\\o" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_CmdExec_2147984407_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/CmdExec!atmn"
        threat_id = "2147984407"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "CmdExec"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "/c (powershell" wide //weight: 10
        $x_10_2 = "-NoProfile" wide //weight: 10
        $x_10_3 = "Get-CimInstance" wide //weight: 10
        $x_10_4 = "Win32_LogicalDisk" wide //weight: 10
        $x_10_5 = "DeviceID" wide //weight: 10
        $x_10_6 = "DriveType" wide //weight: 10
        $x_10_7 = "FreeSpace" wide //weight: 10
        $x_10_8 = "VolumeName" wide //weight: 10
        $x_10_9 = "%TEMP%\\e" wide //weight: 10
        $x_10_10 = "NEMESIIS-END>>%TEMP%\\o" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

