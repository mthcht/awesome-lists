rule HackTool_MSIL_SrvTq_A_2147984547_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:MSIL/SrvTq.A"
        threat_id = "2147984547"
        type = "HackTool"
        platform = "MSIL: .NET intermediate language scripts"
        family = "SrvTq"
        severity = "High"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {0a 06 05 6f ?? ?? ?? ?? 0b 07 72 ?? ?? ?? ?? 03 6f ?? ?? ?? ?? 0e 04 28 ?? ?? ?? ?? 2d ?? 07 72 ?? ?? ?? ?? 0e 04 6f ?? ?? ?? ?? 06 05 07 14 6f ?? ?? ?? ?? 25}  //weight: 6, accuracy: Low
        $x_4_2 = "SrvTq.Client" ascii //weight: 4
        $x_2_3 = "ImpersonatedProcessLauncher" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_6_*) and 1 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_4_*))) or
            (all of ($x*))
        )
}

