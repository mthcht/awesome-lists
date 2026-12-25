rule Trojan_Win64_Kepavll_2147985353_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Kepavll!atmn"
        threat_id = "2147985353"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Kepavll"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Local\\PanelClientSingleInstance" ascii //weight: 3
        $x_3_2 = ".panel-client-id" ascii //weight: 3
        $x_1_3 = "/command_result" ascii //weight: 1
        $x_1_4 = "main.encodePowerShellCommand" ascii //weight: 1
        $x_1_5 = "main.ensureLogonTask" ascii //weight: 1
        $x_1_6 = "Panel remote support client" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_3_*) and 2 of ($x_1_*))) or
            (all of ($x*))
        )
}

