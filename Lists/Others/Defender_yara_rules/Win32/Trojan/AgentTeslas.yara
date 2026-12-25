rule Trojan_Win32_AgentTeslas_2147985332_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/AgentTeslas!atmn"
        threat_id = "2147985332"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "AgentTeslas"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Orcus.Commands.Passwords.Applications.WinSCP" ascii //weight: 3
        $x_2_2 = "Orcus.Plugins.IPathInformation.KeyLogFile" ascii //weight: 2
        $x_2_3 = "LiveKeyloggerCommand" ascii //weight: 2
        $x_2_4 = "Orcus.Commands.DropAndExecute" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

