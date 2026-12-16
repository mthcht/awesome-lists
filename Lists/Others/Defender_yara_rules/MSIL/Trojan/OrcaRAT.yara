rule Trojan_MSIL_OrcaRAT_AMTB_2147984324_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/OrcaRAT!AMTB"
        threat_id = "2147984324"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "OrcaRAT"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "OrcaRAT" ascii //weight: 1
        $x_1_2 = "ORCA AGENT" ascii //weight: 1
        $x_1_3 = "OrcaAgent.Obfuscation" ascii //weight: 1
        $x_1_4 = "ORCEND" ascii //weight: 1
        $x_1_5 = "OrcaAgent.AgentConfig" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

