rule Trojan_MSIL_SmallDown_DA_2147984373_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/SmallDown.DA!MTB"
        threat_id = "2147984373"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "SmallDown"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {46 e5 18 33 3b 18 01 00 00 38 6a 0a 00 00 07 20 26 88 0c 4c 3b b0 00 00 00 2b 00 07 20 01 80 80 50 2e 64 38 50 0a 00 00 07 20 5a cb ad b6 35 1a 07 20 26 7e 4c 5a 2e 7b 2b 00 07 20 5a cb ad b6 3b 9a 00 00 00 38 2e 0a 00 00 07 20 b8 09 96 c5 3b b6 00 00 00 2b 00 07 20 b2 84 d7 d3 3b 93 00 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_SmallDown_DB_2147984374_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/SmallDown.DB!MTB"
        threat_id = "2147984374"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "SmallDown"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "exploit worked" ascii //weight: 1
        $x_1_2 = "should execute your command as system" ascii //weight: 1
        $x_1_3 = "AmsiScanBuffer" ascii //weight: 1
        $x_1_4 = "nms_gp_enc" ascii //weight: 1
        $x_1_5 = "C:\\Windows\\Temp\\nms_" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

