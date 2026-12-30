rule Trojan_Win32_IISNemesTask_A_2147985632_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/IISNemesTask.A!cmd"
        threat_id = "2147985632"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "IISNemesTask"
        severity = "Critical"
        info = "cmd: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "schtasks" wide //weight: 1
        $x_1_2 = "/create" wide //weight: 1
        $x_1_3 = "WinDefUpd" wide //weight: 1
        $x_1_4 = "HourlyUpdate" wide //weight: 1
        $x_1_5 = "NGEN_v3.5" wide //weight: 1
        $x_1_6 = "NGEN v3.5.30729.5420" wide //weight: 1
        $x_1_7 = "MicrosoftEdgeUpdateTaskMachineCore" wide //weight: 1
        $n_10_8 = "\\microsoft\\edgeupdate\\microsoftedgeupdate.exe" wide //weight: -10
        $n_10_9 = "\\program files" wide //weight: -10
    condition:
        (filesize < 20MB) and
        (not (any of ($n*))) and
        (3 of ($x*))
}

